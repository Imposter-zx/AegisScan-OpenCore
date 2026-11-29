"""
Finding validator for AegisScan Strategic v4.0.

Phase 0 honesty policy
-----------------------
The previous implementation marked every finding as validated=True with
confidence="High" unconditionally, without making any real probe.

This is replaced with an honest implementation that:
* Logs a clear STUB warning.
* Leaves validated=False and confidence="Unverified" unless a real probe
  confirms the finding (Phase 3).
* Never fabricates validation results.
"""

import logging
from typing import List, Optional

from core.models import Finding
from core.module_base import ModuleMetadata, ScanModule


class SafeValidator(ScanModule):
    """
    Heuristic-based finding validator.

    Current state (Phase 0/1 / stub)
    ~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~
    Real HTTP probe logic (safe, non-destructive confirmation of findings)
    is planned for Phase 3.  Until then this method marks findings as
    unverified so downstream reports accurately reflect confidence levels.
    """

    metadata = ModuleMetadata(
        name="validator",
        version="4.0.0",
        category="validation",
        description="Non-destructive finding validator.",
        requires_tools=[],
        timeout_seconds=30,
    )

    def __init__(self, target: str) -> None:
        super().__init__(target)
        self.logger = logging.getLogger("AegisScan.Validator")

    def run(self, target: Optional[str] = None) -> List[Finding]:
        if target:
            self.target = target
        return []

    def confirm(self, findings: list) -> list:
        """
        Attempt to confirm each finding via a safe probe.

        In this stub implementation no network requests are made.
        Each finding receives validated=False and confidence="Unverified"
        to prevent misleading reports.

        Phase 3 will implement per-finding-type HTTP probes.
        """
        if not findings:
            return findings

        self._stub_warn("finding validation (no real HTTP probes performed)")

        for finding in findings:
            # Do not overwrite a validated flag that was already set by another
            # module with real evidence.
            if "validated" not in finding:
                finding["validated"] = False
            if "confidence" not in finding:
                finding["confidence"] = "Unverified"

        return findings
