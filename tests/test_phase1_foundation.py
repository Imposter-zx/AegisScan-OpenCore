"""Phase 1 tests for config wiring, module contract, and engine reliability."""

import os
import subprocess
import sys
import tempfile
import unittest
import warnings
from unittest.mock import patch

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from core.base import BaseScanner
from core.config import Config
from core.engine import ScanningEngine
from core.mission import MissionEngine, MissionTypes
from core.models import Finding, Severity
from core.module_base import ModuleMetadata, ScanModule
from core.scope import ScopeGuard, ScopeViolation
from modules.scanners import VulnerabilityScanner as LegacyAlias
from modules.vulnerability_scanner import VulnerabilityScanner as CanonicalScanner


class _DummyOKModule(ScanModule):
    metadata = ModuleMetadata(
        name="dummy_ok",
        version="1.0.0",
        category="test",
        description="Returns a single test finding.",
        timeout_seconds=10,
    )

    def run(self, target=None):
        return [
            Finding(
                title="Dummy Finding",
                description="Controlled local test finding.",
                target=target or self.target,
                severity=Severity.LOW,
                source_module=self.metadata.name,
            )
        ]


class _DummyCrashingModule(ScanModule):
    metadata = ModuleMetadata(name="dummy_crash", category="test")

    def run(self, target=None):
        raise RuntimeError("Simulated module failure")


class TestConfigAndMissionWiring(unittest.TestCase):
    """Verify config validation and MissionEngine threshold wiring."""

    def test_validate_yaml_config_rejects_invalid_values(self):
        with self.assertRaises(ValueError):
            Config.validate_yaml_config({"general": {"default_timeout": 0}})
        with self.assertRaises(ValueError):
            Config.validate_yaml_config({"general": {"max_concurrent_scans": 0}})
        with self.assertRaises(ValueError):
            Config.validate_yaml_config(
                {"stealth": {"jitter_min": 5.0, "jitter_max": 2.0}}
            )
        with self.assertRaises(ValueError):
            Config.validate_yaml_config(
                {"missions": {"recon": {"depth_limit": 5}}}
            )
        with self.assertRaises(ValueError):
            Config.validate_yaml_config({"scope": {"allowed_cidrs": "10.0.0.0/8"}})

    def test_mission_engine_reads_config_thresholds(self):
        cfg = {
            "missions": {
                "recon": {
                    "noise_threshold": 20,
                    "intel_goal": 40,
                    "depth_limit": 1,
                }
            }
        }
        m = MissionEngine(mission_type=MissionTypes.RECON, config=cfg)
        self.assertEqual(m.noise_budget, 20)
        self.assertEqual(m.thresholds["noise_limit"], 20)
        self.assertEqual(m.thresholds["intel_goal"], 40)
        self.assertEqual(m.depth_limit, 1)

        m.record_action(noise_cost=20, intel_gain=10)
        self.assertTrue(m.should_disengage())

    def test_mission_engine_invalid_type_or_negative_action_raises(self):
        with self.assertRaises(ValueError):
            MissionEngine(mission_type="ATTACK")
        m = MissionEngine(mission_type=MissionTypes.RECON, config={})
        with self.assertRaises(ValueError):
            m.record_action(noise_cost=-1, intel_gain=5)

    def test_mission_evaluate_gain_vs_exposure_caution(self):
        m = MissionEngine(mission_type=MissionTypes.RECON, config={})
        m.record_action(noise_cost=20, intel_gain=5)
        self.assertEqual(m.evaluate_gain_vs_exposure(), "CAUTION")


class TestModuleContractAndConsolidation(unittest.TestCase):
    """Verify ScanModule contract, ScopeGuard enforcement, and consolidation."""

    def test_module_execute_enforces_scope_guard(self):
        mod = _DummyOKModule("8.8.8.8")
        guard = ScopeGuard(allowed_cidrs=[])
        with self.assertRaises(ScopeViolation):
            mod.execute("8.8.8.8", scope_guard=guard)

    def test_module_execute_succeeds_in_scope(self):
        mod = _DummyOKModule("127.0.0.1")
        guard = ScopeGuard(allowed_cidrs=[])
        result = mod.execute("127.0.0.1", scope_guard=guard)
        self.assertTrue(result.success)
        self.assertEqual(len(result.findings), 1)
        self.assertEqual(result.findings[0].source_module, "dummy_ok")

    def test_module_execute_isolates_module_errors(self):
        mod = _DummyCrashingModule("127.0.0.1")
        guard = ScopeGuard(allowed_cidrs=[])
        result = mod.execute("127.0.0.1", scope_guard=guard)
        self.assertFalse(result.success)
        self.assertIn("Simulated module failure", result.error)
        self.assertEqual(result.findings, [])

    def test_execute_hardened_handles_timeout(self):
        scanner = BaseScanner("127.0.0.1")
        with patch(
            "subprocess.run", side_effect=subprocess.TimeoutExpired(cmd="x", timeout=1)
        ):
            out = scanner.execute_hardened(["echo", "hi"], timeout=1)
        self.assertEqual(out, "TIMEOUT")

    def test_legacy_vulnerability_scanner_alias_warns(self):
        with warnings.catch_warnings(record=True) as caught:
            warnings.simplefilter("always")
            LegacyAlias("127.0.0.1")
        self.assertTrue(any(issubclass(w.category, DeprecationWarning) for w in caught))
        self.assertTrue(issubclass(CanonicalScanner, ScanModule))


class TestEngineReliability(unittest.TestCase):
    """Verify ScanningEngine lifecycle, depth capping, cancellation, and error isolation."""

    def test_engine_rejects_invalid_depth_or_mode(self):
        with self.assertRaises(ValueError):
            ScanningEngine("127.0.0.1", 5, "json")
        with self.assertRaises(ValueError):
            ScanningEngine("127.0.0.1", 1, "json", mode="invalid")

    def test_engine_caps_depth_to_mission_limit_and_wires_config(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            cfg = {
                "stealth": {"jitter_min": 0.1, "jitter_max": 0.2},
                "missions": {"validation": {"noise_threshold": 30, "intel_goal": 75, "depth_limit": 1}},
                "reporting": {"output_directory": tmpdir},
            }
            engine = ScanningEngine(
                "127.0.0.1",
                depth=3,
                output_format="json",
                mission_type=MissionTypes.VALIDATION,
                config=cfg,
            )
            self.assertEqual(engine.effective_depth, 1)
            self.assertEqual(engine.jitter_min, 0.1)
            self.assertEqual(engine.jitter_max, 0.2)
            self.assertEqual(engine.reporter.report_dir, tmpdir)

    def test_engine_run_enforces_scope_guard(self):
        engine = ScanningEngine(
            "8.8.8.8",
            depth=1,
            output_format="json",
            scope_guard=ScopeGuard(allowed_cidrs=[]),
        )
        with self.assertRaises(ScopeViolation):
            engine.run()
        self.assertEqual(engine.status, "blocked")

    def test_engine_isolates_phase_errors_and_runs_cleanup(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            cfg = {"reporting": {"output_directory": tmpdir}}
            engine = ScanningEngine("127.0.0.1", 1, "json", config=cfg)
            with patch.object(
                engine, "_execute_recon_phase", side_effect=RuntimeError("boom")
            ), patch.object(engine, "_cleanup") as mock_cleanup:
                engine.run()
            self.assertEqual(engine.status, "completed_with_errors")
            self.assertEqual(len(engine.phase_errors), 1)
            self.assertEqual(engine.phase_errors[0]["phase"], "RECON")
            mock_cleanup.assert_called_once()

    def test_engine_cancellation_stops_lifecycle(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            cfg = {"reporting": {"output_directory": tmpdir}}
            engine = ScanningEngine("127.0.0.1", 1, "json", config=cfg)

            def _cancel_during_recon():
                engine.cancel()

            with patch.object(engine, "_execute_recon_phase", side_effect=_cancel_during_recon):
                engine.run()
            self.assertEqual(engine.status, "cancelled")


if __name__ == "__main__":
    unittest.main()
