"""
Intelligence engine for AegisScan Strategic v4.0.

Phase 0 honesty policy
-----------------------
The NVD 2.0 API call was previously commented out and replaced by a
2-entry hard-coded knowledge base.  This is replaced with an honest stub
that:
* Logs a prominent STUB warning.
* Returns an empty list (no fabricated CVEs).
* Preserves the NVD API URL and CPE construction so Phase 5 can
  activate real lookups by wiring the env-var API key.
"""

import logging

import requests


class IntelligenceEngine:
    """CVE correlation and severity classification engine."""

    NVD_API_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"

    def __init__(self) -> None:
        self.logger = logging.getLogger("AegisScan.Intelligence")

    def correlate_cve(self, component: str, version: str) -> list:
        """
        Correlate *component*/*version* against the NVD CVE database.

        Current state (Phase 0 / stub)
        ~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~
        The NVD API integration is not yet active.  This method returns an
        empty list rather than fabricated CVE data.

        Phase 5 will activate real NVD 2.0 API lookups using the
        AEGISCAN_API_KEY environment variable.

        Parameters
        ----------
        component:
            Software component name (e.g. "apache", "wordpress").
        version:
            Version string (e.g. "2.4.49", "5.0").

        Returns
        -------
        list
            List of CVE dicts when real data is available; empty list otherwise.
        """
        self.logger.warning(
            "[STUB] CVE correlation for %s %s is not yet implemented. "
            "Returning no CVE data.  Phase 5 will add live NVD lookups.",
            component,
            version,
        )
        # CPE string preserved for Phase 5 — do not remove.
        # cpe_str = (
        #     f"cpe:2.3:a:{component.lower()}:{component.lower()}:{version}"
        #     ":*:*:*:*:*:*:*"
        # )
        # params = {"cpeName": cpe_str, "resultsPerPage": 10}
        # response = requests.get(self.NVD_API_URL, params=params, timeout=15)
        # return self._parse_nvd_response(response.json())
        return []

    def classify_severity(self, cvss_score: float) -> str:
        """Map a CVSS base score to a severity label."""
        if cvss_score >= 9.0:
            return "CRITICAL"
        if cvss_score >= 7.0:
            return "HIGH"
        if cvss_score >= 4.0:
            return "MEDIUM"
        return "LOW"
