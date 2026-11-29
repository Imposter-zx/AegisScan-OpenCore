import logging
import random
import threading
import time
from datetime import datetime
from typing import Any, Dict, List, Optional

from core.config import Config
from core.intelligence import IntelligenceEngine
from core.memory import EngagementMemory
from core.mission import MissionEngine, MissionTypes
from core.models import Finding
from core.reporter import Reporter
from core.scope import ScopeGuard, ScopeViolation
from core.tactics import TacticalBrain, TacticalStates
from modules.fingerprinter import Fingerprinter
from modules.scanners import ReconModule, TrafficScanner
from modules.validator import SafeValidator
from modules.vulnerability_scanner import VulnerabilityScanner as AdvancedVulnScanner
from utils.network import detect_cdn


class ScanningEngine:
    """Core orchestration engine driving mission-aware assessment phases."""

    def __init__(
        self,
        target: str,
        depth: int,
        output_format: str,
        mode: str = Config.MODE_AUDIT,
        mission_type: str = MissionTypes.RECON,
        stealth: bool = False,
        scope_guard: Optional[ScopeGuard] = None,
        operator_consented: bool = False,
        config: Optional[Dict[str, Any]] = None,
    ) -> None:
        Config.validate_mode(mode)
        if not isinstance(depth, int) or isinstance(depth, bool) or not (1 <= depth <= 3):
            raise ValueError(f"Invalid depth '{depth}'. Must be an integer between 1 and 3.")

        self.target = target
        self.depth = depth
        self.output_format = output_format
        self.mode = mode
        self.stealth = stealth or mode == Config.MODE_STEALTH
        self.operator_consented = operator_consented
        self.logger = logging.getLogger("AegisScan.Engine")

        self.findings: List[Dict[str, Any]] = []
        self.phase_errors: List[Dict[str, str]] = []
        self.pressure_level = 0
        self.status = "initialized"
        self._cancelled = threading.Event()

        # Configuration & Scope Guard
        self._config = config if config is not None else Config._yaml_config
        self.scope_guard = (
            scope_guard
            if scope_guard is not None
            else ScopeGuard.from_config(self._config)
        )
        self.jitter_min, self.jitter_max = self._resolve_jitter_bounds()

        # Strategic & Tactical Layers
        self.mission = MissionEngine(mission_type=mission_type, config=self._config)
        self.effective_depth = min(self.depth, self.mission.depth_limit)
        if self.effective_depth < self.depth:
            self.logger.info(
                "[MISSION] Depth capped from %d to %d by mission '%s' depth_limit.",
                self.depth,
                self.effective_depth,
                self.mission.mission_type,
            )

        self.memory = EngagementMemory()
        self.brain = TacticalBrain(self.memory, mission=self.mission)

        # Core Components
        report_dir = (
            self._config.get("reporting", {}).get("output_directory", "reports")
            if isinstance(self._config, dict)
            else "reports"
        )
        self.reporter = Reporter(output_format, report_dir=report_dir)
        self.intel = IntelligenceEngine()
        self.fingerprinter = Fingerprinter(target)
        self.validator = SafeValidator(target)
        self.traffic_scanner = TrafficScanner(target)
        self.vuln_scanner = AdvancedVulnScanner(target)

    def _resolve_jitter_bounds(self) -> tuple:
        stealth_cfg = self._config.get("stealth", {}) if isinstance(self._config, dict) else {}
        j_min = float(stealth_cfg.get("jitter_min", 1.0))
        j_max = float(stealth_cfg.get("jitter_max", 3.0))
        if j_min < 0 or j_max < j_min:
            raise ValueError("Invalid stealth jitter bounds in configuration.")
        return j_min, j_max

    def cancel(self) -> None:
        """Request cooperative cancellation of an active scan."""
        self._cancelled.set()
        self.status = "cancelled"
        self.logger.warning("[ENGINE] Scan cancellation requested for %s.", self.target)

    def is_cancelled(self) -> bool:
        return self._cancelled.is_set()

    def adjust_tactics(self, response_code: int = 200) -> None:
        """Adaptive scanning: adjusts behavior based on target defensive behavior."""
        if response_code in [403, 429]:
            self.pressure_level += 2
            self.logger.warning(
                "[ADAPTIVE] Defensive pressure detected (%s). Escalating stealth...",
                response_code,
            )
            self.jitter(multiplier=2)
        elif self.pressure_level > 0:
            self.pressure_level -= 0.5

    def jitter(self, multiplier: float = 1) -> None:
        """Tactical delay bounded by configured stealth jitter range."""
        if self.stealth:
            base_delay = random.uniform(self.jitter_min, self.jitter_max)
            delay = base_delay * multiplier
            time.sleep(max(0.05, delay))

    def run(self) -> None:
        """Execute the mission state machine within ScopeGuard boundaries."""
        # Security boundary: always authorize before any phase runs.
        try:
            self.scope_guard.authorize(
                self.target, operator_consented=self.operator_consented
            )
        except ScopeViolation:
            self.status = "blocked"
            raise

        self.logger.info(
            "=== AegisScan Strategic v4.0 Framework: %s [Mission: %s] ===",
            self.target,
            self.mission.mission_type,
        )
        self.findings = []
        self.phase_errors = []
        self._cancelled.clear()
        self.brain.current_state = TacticalStates.RECON
        self.brain.phase_history = []
        self.status = "running"

        try:
            while (
                not self._cancelled.is_set()
                and self.brain.current_state != TacticalStates.DISENGAGE
            ):
                current_phase = self.brain.current_state
                self.logger.info("[PHASE] Transitioning to %s...", current_phase)

                try:
                    if current_phase == TacticalStates.RECON:
                        self._execute_recon_phase()
                    elif current_phase == TacticalStates.ENUMERATION:
                        self._execute_enumeration_phase()
                    elif current_phase == TacticalStates.VALIDATION:
                        self._execute_validation_phase()
                    elif current_phase == TacticalStates.PRESSURE_DETECTED:
                        self._handle_pressure_phase()
                except ScopeViolation:
                    raise
                except Exception as exc:
                    self.logger.error(
                        "[PHASE:%s] Isolated phase error: %s",
                        current_phase,
                        exc,
                        exc_info=True,
                    )
                    self.phase_errors.append(
                        {"phase": current_phase, "error": str(exc)}
                    )
                    self.brain.current_state = TacticalStates.DISENGAGE
                    break

                if self._cancelled.is_set():
                    break

                next_phase = self.brain.decide_next_phase(self.findings)
                if (
                    next_phase == current_phase
                    and current_phase != TacticalStates.PRESSURE_DETECTED
                ):
                    break

            self._normalize_findings()
            self._apply_mitre_mapping()

            mission_summary = {
                "objective": self.mission.mission_type,
                "achieved": self.mission.intel_value
                >= self.mission.thresholds["intel_goal"],
                "noise_generated": self.mission.current_noise,
                "intel_gained": self.mission.intel_value,
            }

            self.reporter.generate(
                self.target,
                self.findings,
                {
                    "mode": self.mode,
                    "phases": self.brain.phase_history,
                    "mission": mission_summary,
                },
            )

            self._send_webhook_notifications(
                target=self.target,
                findings=self.findings,
                mission_summary=mission_summary,
            )

            if self._cancelled.is_set():
                self.status = "cancelled"
            elif self.phase_errors:
                self.status = "completed_with_errors"
            else:
                self.status = "completed"

            self.logger.info(
                "Strategic %s cycle finished (status=%s).",
                self.mission.mission_type,
                self.status,
            )
        except Exception:
            self.status = "failed"
            raise
        finally:
            self._cleanup()

    def _normalize_findings(self) -> None:
        """Normalize raw finding dicts/models via the canonical Finding schema."""
        normalized: List[Dict[str, Any]] = []
        for item in self.findings:
            if isinstance(item, Finding):
                normalized.append(item.to_dict())
            elif isinstance(item, dict):
                item_copy = dict(item)
                item_copy.setdefault("target", self.target)
                item_copy.setdefault("title", item_copy.get("type", "Finding"))
                normalized.append(Finding.from_dict(item_copy).to_dict())
        self.findings = normalized

    def _send_webhook_notifications(
        self, target: str, findings: List[Dict], mission_summary: Dict
    ) -> None:
        """Send scan results to configured webhook endpoints for SIEM/SOAR integration."""
        try:
            import requests

            webhook_url = ""  # Phase 7 will wire config/env webhook URLs
            if not webhook_url:
                return

            payload = {
                "timestamp": datetime.now().isoformat(),
                "target": target,
                "scanner": "AegisScan Strategic v4.0",
                "mission": mission_summary,
                "findings_summary": {
                    "total_findings": len(findings),
                    "critical": len(
                        [f for f in findings if f.get("severity") == "CRITICAL"]
                    ),
                    "high": len([f for f in findings if f.get("severity") == "HIGH"]),
                    "medium": len(
                        [f for f in findings if f.get("severity") == "MEDIUM"]
                    ),
                    "low": len([f for f in findings if f.get("severity") == "LOW"]),
                },
                "findings": findings[:10],
            }

            headers = {
                "Content-Type": "application/json",
                "User-Agent": "AegisScan-Strategic/v4.0",
            }
            response = requests.post(
                webhook_url, json=payload, headers=headers, timeout=10
            )
            if response.status_code in [200, 201, 202]:
                self.logger.info(
                    "Webhook notification sent successfully to %s", webhook_url
                )
            else:
                self.logger.warning(
                    "Webhook notification failed with status %s: %s",
                    response.status_code,
                    response.text,
                )
        except Exception as exc:
            self.logger.error("Failed to send webhook notification: %s", exc)

    def _execute_recon_phase(self) -> None:
        self.jitter()
        self.mission.record_action(noise_cost=2, intel_gain=10)

        cdn_info = detect_cdn(self.target)
        self.fingerprinter.analyze(cdn_info)
        recon = ReconModule(self.target, stealth=self.stealth)
        recon.detect_stack()

        self.memory.log_behavior(latency=1.2, status_code=200)

    def _execute_enumeration_phase(self) -> None:
        self.jitter(multiplier=1.5)
        self.mission.record_action(noise_cost=10, intel_gain=25)

        if self.effective_depth > 1:
            if not self.memory.is_blocked("vulnerability_scan"):
                vuln_results = self.vuln_scanner.run_comprehensive_scan()
                for severity_level, count in vuln_results["results_by_severity"].items():
                    if count > 0:
                        self.findings.append(
                            Finding(
                                title=f"{severity_level.upper()} Severity Summary",
                                description=f"Found {count} {severity_level} severity vulnerabilities",
                                target=self.target,
                                category="vulnerability_summary",
                                severity=severity_level,
                                source_module="vulnerability_scanner",
                                metadata={"count": count},
                            ).to_dict()
                        )

    def _execute_validation_phase(self) -> None:
        self.logger.info(
            "Performing heuristic-based validation for current findings..."
        )
        self.findings = self.validator.confirm(self.findings)

    def _handle_pressure_phase(self) -> None:
        self.logger.warning(
            "[TACTICS] Target defense detected. Implementing adaptive cooldown."
        )
        time.sleep(random.uniform(self.jitter_min, self.jitter_max))
        self.stealth = True

    def _apply_mitre_mapping(self) -> None:
        """Maps finding components to MITRE ATT&CK techniques."""
        for finding in self.findings:
            component = (
                finding.get("source_module") or finding.get("component") or "recon"
            ).lower()
            finding["mitre_attack"] = self.brain.get_mitre_mapping(component)

    def _cleanup(self) -> None:
        """Operational cleanup of temporary engagement artifacts."""
        self.logger.debug("Operational cleanup of temporary engagement artifacts...")
