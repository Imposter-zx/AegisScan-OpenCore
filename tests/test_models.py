"""Unit tests for canonical Finding model validation and serialization."""

import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from core.models import Confidence, Finding, Severity


class TestFindingModel(unittest.TestCase):
    """Test canonical Finding model behavior, validation, and serialization."""

    def test_valid_finding_defaults(self):
        f = Finding(
            title="Exposed Status Endpoint",
            description="Server status page is accessible.",
            target="127.0.0.1",
        )
        self.assertTrue(len(f.id) > 0)
        self.assertTrue(len(f.timestamp) > 0)
        self.assertEqual(f.severity, Severity.INFO)
        self.assertEqual(f.confidence, Confidence.UNVERIFIED)
        self.assertFalse(f.validated)
        self.assertEqual(f.evidence, [])
        self.assertEqual(f.cve_ids, [])
        self.assertEqual(f.cwe_ids, [])

    def test_case_insensitive_enum_normalization(self):
        f = Finding(
            title="Test",
            description="Desc",
            target="127.0.0.1",
            severity="high",
            confidence="medium",
        )
        self.assertEqual(f.severity, Severity.HIGH)
        self.assertEqual(f.confidence, Confidence.MEDIUM)

    def test_dict_and_json_round_trip(self):
        original = Finding(
            title="Apache Path Traversal",
            description="Sample description",
            target="127.0.0.1",
            category="cve_match",
            severity=Severity.CRITICAL,
            confidence=Confidence.HIGH,
            validated=True,
            source_module="vulnerability_scanner",
            evidence=["GET /cgi-bin/ HTTP/1.1 200 OK"],
            cve_ids=["CVE-2021-41773"],
            cwe_ids=["CWE-22"],
            remediation="Upgrade Apache HTTP Server.",
            mitre_attack="T1595.002",
            metadata={"port": 80},
        )
        as_dict = original.to_dict()
        restored_from_dict = Finding.from_dict(as_dict)
        self.assertEqual(restored_from_dict.id, original.id)
        self.assertEqual(restored_from_dict.severity, Severity.CRITICAL)
        self.assertEqual(restored_from_dict.cve_ids, ["CVE-2021-41773"])
        self.assertEqual(restored_from_dict.metadata, {"port": 80})

        as_json = original.to_json()
        restored_from_json = Finding.from_json(as_json)
        self.assertEqual(restored_from_json.title, original.title)
        self.assertEqual(restored_from_json.cwe_ids, ["CWE-22"])

    def test_legacy_dict_deserialization(self):
        legacy = {
            "title": "Legacy Finding",
            "target": "127.0.0.1",
            "type": "vulnerability_summary",
            "component": "nmap",
            "severity": "low",
            "evidence": "raw banner",
        }
        f = Finding.from_dict(legacy)
        self.assertEqual(f.category, "vulnerability_summary")
        self.assertEqual(f.source_module, "nmap")
        self.assertEqual(f.severity, Severity.LOW)
        self.assertEqual(f.evidence, ["raw banner"])

    def test_invalid_finding_data_raises_value_error(self):
        with self.assertRaises(ValueError):
            Finding(title="", description="d", target="127.0.0.1")
        with self.assertRaises(ValueError):
            Finding(title="t", description="d", target="")
        with self.assertRaises(ValueError):
            Finding(title="t", description="d", target="127.0.0.1", severity="EXTREME")
        with self.assertRaises(ValueError):
            Finding(title="t", description="d", target="127.0.0.1", confidence="SURE")
        with self.assertRaises(ValueError):
            Finding(title="t", description="d", target="127.0.0.1", metadata="not-a-dict")
        with self.assertRaises(ValueError):
            Finding.from_dict({"title": "Only title"})
        with self.assertRaises(ValueError):
            Finding.from_json("{invalid json")


if __name__ == "__main__":
    unittest.main()
