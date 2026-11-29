"""Tests for Phase 0 crash, security, config, and stub-honesty fixes."""

import hashlib
import logging
import os
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from core.config import Config
from core.engine import ScanningEngine
from core.intelligence import IntelligenceEngine
from modules.fingerprinter import Fingerprinter
from modules.scanners import NmapModule
from modules.validator import SafeValidator
from modules.vulnerability_scanner import VulnerabilityScanner


class TestPhase0Fixes(unittest.TestCase):
    """Regression and verification tests for Phase 0 fixes."""

    def test_pressure_level_initialized_and_adjust_tactics_works(self):
        engine = ScanningEngine("127.0.0.1", 1, "json")
        self.assertEqual(engine.pressure_level, 0)
        engine.adjust_tactics(response_code=403)
        self.assertEqual(engine.pressure_level, 2)
        engine.adjust_tactics(response_code=200)
        self.assertEqual(engine.pressure_level, 1.5)

    @patch("core.engine.ScanningEngine._send_webhook_notifications")
    @patch("core.engine.Reporter.generate")
    @patch("core.engine.ScanningEngine._execute_recon_phase")
    def test_webhook_called_once_per_run(
        self, mock_recon, mock_report, mock_webhook
    ):
        engine = ScanningEngine("127.0.0.1", 1, "json")
        engine.run()
        self.assertEqual(mock_webhook.call_count, 1)

    def test_verify_tool_integrity_real_sha256(self):
        with tempfile.NamedTemporaryFile(delete=False) as tf:
            tf.write(b"fake-binary-content")
            path = tf.name
        try:
            real_hash = hashlib.sha256(b"fake-binary-content").hexdigest()
            self.assertTrue(Config.verify_tool_integrity(path, real_hash))
            self.assertFalse(Config.verify_tool_integrity(path, "0" * 64))
            self.assertFalse(
                Config.verify_tool_integrity("/nonexistent/binary", real_hash)
            )
        finally:
            os.unlink(path)

    def test_validate_startup_config_missing_env_warns_without_crashing(self):
        with patch.dict(os.environ, {}, clear=True):
            Config.validate_startup_config()

    def test_nmap_absent_returns_empty_string_gracefully(self):
        scanner = NmapModule("127.0.0.1")
        with patch("shutil.which", return_value=None):
            result = scanner.scan_services()
        self.assertEqual(result, "")

    def test_nmap_stealth_uses_t1_timing(self):
        scanner = NmapModule("127.0.0.1", stealth=True)
        with patch("shutil.which", return_value="/usr/bin/nmap"):
            with patch.object(scanner, "execute_hardened", return_value="ok") as mock_exec:
                scanner.scan_services()
                cmd = mock_exec.call_args[0][0]
                self.assertIn("-T1", cmd)
                self.assertNotIn("-T4", cmd)

    def test_vulnerability_scanner_never_fabricates_findings(self):
        vs = VulnerabilityScanner("127.0.0.1")
        with patch("shutil.which", return_value=None):
            results = vs.run_comprehensive_scan()
        self.assertEqual(results["total_vulnerabilities"], 0)
        self.assertEqual(results["detailed_results"]["nuclei"], [])
        self.assertEqual(results["detailed_results"]["nikto"], [])
        self.assertEqual(results["detailed_results"]["custom_checks"], [])

    def test_intelligence_correlate_cve_does_not_fabricate(self):
        intel = IntelligenceEngine()
        with self.assertLogs("AegisScan.Intelligence", level=logging.WARNING):
            cves = intel.correlate_cve("wordpress", "5.0")
        self.assertEqual(cves, [])

    def test_safe_validator_does_not_fabricate_high_confidence(self):
        validator = SafeValidator("127.0.0.1")
        findings = [{"title": "Example"}]
        result = validator.confirm(findings)
        self.assertFalse(result[0]["validated"])
        self.assertEqual(result[0]["confidence"], "Unverified")

    def test_fingerprinter_does_not_fabricate_wordpress_from_hostname(self):
        fp = Fingerprinter("wordpress-test.local")
        result = fp.analyze({"name": "None", "active": False})
        self.assertIsNone(result["cms"])
        self.assertIsNone(result["version"])


if __name__ == "__main__":
    unittest.main()
