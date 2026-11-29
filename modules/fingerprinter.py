"""
Technology fingerprinting module for AegisScan Strategic v4.0.

Phase 0 honesty policy
-----------------------
The previous implementation only detected WordPress when "wordpress" appeared
in the target string — this is documented as a stub with a clear warning.
Real HTTP header fingerprinting (httpx-based) is planned for Phase 3.
"""

import logging
from typing import List, Optional

try:
    import httpx
except ImportError:
    httpx = None  # type: ignore[assignment]

from core.models import Finding
from core.module_base import ModuleMetadata, ScanModule


class Fingerprinter(ScanModule):
    """
    Technology fingerprinter.

    Current state (Phase 0/1 / stub)
    ~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~
    * Does not make real HTTP requests.
    * Returns None for all fingerprint values unless the target string
      itself encodes a known technology name.
    * Logs a STUB warning on every call so operators are not misled.

    Phase 3 will implement real httpx-based header + response-body
    fingerprinting.
    """

    metadata = ModuleMetadata(
        name="fingerprinter",
        version="4.0.0",
        category="recon",
        description="HTTP technology stack and WAF fingerprinter.",
        requires_tools=[],
        timeout_seconds=30,
    )

    def __init__(self, target: str) -> None:
        super().__init__(target)
        self.logger = logging.getLogger("AegisScan.Fingerprinter")

    def run(self, target: Optional[str] = None) -> List[Finding]:
        if target:
            self.target = target
        self.analyze({})
        return []

    def analyze(self, cdn_info: dict) -> dict:
        """
        Attempt to fingerprint the target's technology stack.

        Parameters
        ----------
        cdn_info:
            CDN / WAF information from ``detect_cdn()`` (may be empty dict).

        Returns
        -------
        dict
            Keys: cms, version, server, waf, vulnerabilities.
            Values are None / empty until Phase 3 implements real probing.
        """
        self._stub_warn("HTTP fingerprinting")

        results = {
            "cms": None,
            "version": None,
            "server": None,
            "waf": cdn_info.get("name", "None"),
            "vulnerabilities": [],
        }

        # Only surface information that was already present in the target
        # string — never infer or fabricate.
        if "cloudflare" in str(cdn_info).lower():
            self.logger.info(
                "[FINGERPRINT] Cloudflare indicator present in CDN info."
            )

        return results
