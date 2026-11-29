"""
Core scanner modules for AegisScan Strategic v4.0.

Phase 0 honesty policy
-----------------------
* NmapModule checks whether nmap is installed before attempting a scan.
  When nmap is absent it returns an empty string rather than fabricating data.
* Nmap timing is now tied to the stealth flag (T1 vs T4).
* TrafficScanner is guarded by is_packet_capture_feasible().
* VulnerabilityScanner stubs log clear STUB warnings and return empty lists.
  Real Nuclei / Nikto integration is planned for Phase 3.
"""

import os
import warnings
from typing import List, Optional

from core.models import Finding
from core.module_base import ModuleMetadata, ScanModule


class NmapModule(ScanModule):
    """Wrapper for the nmap system binary."""

    metadata = ModuleMetadata(
        name="nmap",
        version="4.0.0",
        category="recon",
        description="Nmap service-version discovery wrapper.",
        requires_tools=["nmap"],
        timeout_seconds=60,
    )

    def __init__(self, target: str, stealth: bool = False) -> None:
        super().__init__(target)
        self.stealth = stealth

    def run(self, target: Optional[str] = None) -> List[Finding]:
        if target:
            self.target = target
        self.scan_services()
        return []

    def scan_services(self) -> str:
        """
        Run an nmap service-version scan.

        Uses -T1 (paranoid) in stealth mode, -T4 (aggressive) otherwise.
        Returns raw nmap stdout, or an empty string if nmap is unavailable.
        """
        if not self._check_tool("nmap"):
            return ""

        host = self.sanitize_input(self.target)
        timing = "-T1" if self.stealth else "-T4"
        cmd = ["nmap", "-sV", timing, host]
        self.logger.info("Running nmap service scan on %s (timing: %s).", host, timing)
        return self.execute_hardened(cmd, tool_name="nmap")


class TrafficScanner(ScanModule):
    """Passive traffic analysis via tshark (requires root + local network)."""

    metadata = ModuleMetadata(
        name="tshark",
        version="4.0.0",
        category="traffic",
        description="Passive traffic capture via tshark.",
        requires_tools=["tshark"],
        requires_root=True,
        timeout_seconds=30,
    )

    def __init__(self, target: str) -> None:
        super().__init__(target)

    def run(self, target: Optional[str] = None) -> List[Finding]:
        if target:
            self.target = target
        self.capture_analysis()
        return []

    def capture_analysis(self, duration: int = 15) -> str:
        """
        Start a passive tshark capture for *duration* seconds.

        Only proceeds when is_packet_capture_feasible() returns True.
        """
        from utils.network import is_packet_capture_feasible

        if not is_packet_capture_feasible(self.target):
            self.logger.info(
                "[TRAFFIC] Packet capture not feasible for %s — skipping.", self.target
            )
            return ""

        cmd = [
            "tshark",
            "-a", f"duration:{duration}",
            "-Y", "http or ftp or telnet or smtp",
            "-T", "fields",
            "-e", "frame.protocols",
            "-e", "ip.src",
            "-e", "ip.dst",
        ]
        return self.execute_hardened(cmd, tool_name="tshark")


class ReconModule(ScanModule):
    """
    Technology-stack reconnaissance module.

    Phase 0/1: Runs nmap if available; CDN detection is placeholder only.
    Phase 3 will add real HTTP header fingerprinting.
    """

    metadata = ModuleMetadata(
        name="recon",
        version="4.0.0",
        category="recon",
        description="Technology-stack reconnaissance module.",
        requires_tools=[],
        timeout_seconds=60,
    )

    def __init__(self, target: str, stealth: bool = False) -> None:
        super().__init__(target)
        self.nmap = NmapModule(target, stealth=stealth)

    def run(self, target: Optional[str] = None) -> List[Finding]:
        if target:
            self.target = target
            self.nmap.target = target
        self.detect_stack()
        return []

    def detect_stack(self) -> dict:
        """
        Detect the target's technology stack.

        Returns a dict with keys: cms, server, language, frameworks, nmap_output.
        All values may be None / empty when the target cannot be probed or tools
        are unavailable.
        """
        self.logger.info("Detecting technology stack for %s ...", self.target)
        results = {
            "cms": None,
            "server": None,
            "language": None,
            "frameworks": [],
            "nmap_output": "",
        }

        # Attempt nmap scan (nmap availability is checked inside NmapModule).
        results["nmap_output"] = self.nmap.scan_services()

        # Go-based reference scanner (compiled demo binary — optional).
        go_bin = "examples/fast_port_scanner_demo"
        if os.name == "nt":
            go_bin += ".exe"
        if os.path.exists(go_bin):
            self.logger.info("Using Go reference scanner (demo).")
            results["go_scan_output"] = self.execute_hardened(
                [os.path.abspath(go_bin), self.sanitize_input(self.target)]
            )

        return results


class LegacyVulnerabilityScanner(ScanModule):
    """
    Deprecated placeholder vulnerability scanner.

    Use ``modules.vulnerability_scanner.VulnerabilityScanner`` instead.
    Kept only for backward compatibility with legacy imports.
    """

    metadata = ModuleMetadata(
        name="legacy_vulnerability_scanner",
        version="4.0.0",
        category="vulnerability",
        description="Deprecated placeholder; use modules.vulnerability_scanner.VulnerabilityScanner.",
        requires_tools=["nuclei", "nikto"],
        timeout_seconds=60,
    )

    def __init__(self, target: str) -> None:
        super().__init__(target)
        warnings.warn(
            "modules.scanners.VulnerabilityScanner is deprecated; "
            "use modules.vulnerability_scanner.VulnerabilityScanner instead.",
            DeprecationWarning,
            stacklevel=2,
        )

    def run(self, target: Optional[str] = None) -> List[Finding]:
        if target:
            self.target = target
        self.run_nuclei()
        self.run_nikto()
        return []

    def run_nuclei(self) -> list:
        """Return empty list — nuclei integration is Phase 3."""
        if not self._check_tool("nuclei"):
            return []
        self._stub_warn("nuclei scan (scanners.py)")
        return []

    def run_nikto(self) -> list:
        """Return empty list — nikto integration is Phase 3."""
        if not self._check_tool("nikto"):
            return []
        self._stub_warn("nikto scan (scanners.py)")
        return []


# Backward-compatible alias (consolidated to modules.vulnerability_scanner.VulnerabilityScanner)
VulnerabilityScanner = LegacyVulnerabilityScanner
