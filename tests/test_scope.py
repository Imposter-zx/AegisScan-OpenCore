"""Tests for ScopeGuard strict default-deny authorization."""

import os
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from core.scope import ScopeGuard, ScopeViolation


class TestScopeGuard(unittest.TestCase):
    """Verify strict default-deny scope enforcement and audit logging."""

    def setUp(self):
        self.tmpdir = tempfile.TemporaryDirectory()
        self.audit_log = os.path.join(self.tmpdir.name, "audit.log")

    def tearDown(self):
        self.tmpdir.cleanup()

    def test_loopback_ipv4_always_allowed(self):
        guard = ScopeGuard(audit_log_path=self.audit_log)
        guard.authorize("127.0.0.1")
        with open(self.audit_log, encoding="utf-8") as fh:
            content = fh.read()
        self.assertIn("AUTHORIZED", content)
        self.assertIn("127.0.0.1", content)

    def test_localhost_always_allowed(self):
        guard = ScopeGuard(audit_log_path=self.audit_log)
        with patch("socket.gethostbyname", return_value="127.0.0.1"):
            guard.authorize("localhost")

    def test_private_ip_denied_by_default_when_not_in_allowed_cidrs(self):
        guard = ScopeGuard(allowed_cidrs=[], audit_log_path=self.audit_log)
        with self.assertRaises(ScopeViolation):
            guard.authorize("192.168.1.50")
        with open(self.audit_log, encoding="utf-8") as fh:
            self.assertIn("DENIED", fh.read())

    def test_private_ip_allowed_when_in_allowed_cidrs(self):
        guard = ScopeGuard(
            allowed_cidrs=["192.168.1.0/24"], audit_log_path=self.audit_log
        )
        guard.authorize("192.168.1.50")

    def test_external_ip_denied_by_default(self):
        guard = ScopeGuard(allowed_cidrs=[], audit_log_path=self.audit_log)
        with self.assertRaises(ScopeViolation):
            guard.authorize("8.8.8.8")

    def test_external_ip_in_cidr_still_requires_operator_consent(self):
        guard = ScopeGuard(
            allowed_cidrs=["93.184.216.0/24"],
            require_explicit_authorization=True,
            audit_log_path=self.audit_log,
        )
        with self.assertRaises(ScopeViolation):
            guard.authorize("93.184.216.34", operator_consented=False)

        # With explicit consent, it is authorized
        guard.authorize("93.184.216.34", operator_consented=True)

    def test_unresolvable_host_denied(self):
        guard = ScopeGuard(
            allowed_cidrs=["0.0.0.0/0"], audit_log_path=self.audit_log
        )
        with patch("socket.gethostbyname", side_effect=OSError("DNS failed")):
            with self.assertRaises(ScopeViolation):
                guard.authorize("nonexistent.invalid.local")

    def test_url_target_extracts_host(self):
        guard = ScopeGuard(
            allowed_cidrs=["10.0.0.0/8"], audit_log_path=self.audit_log
        )
        guard.authorize("http://10.1.2.3:8080/api/v1")

    def test_from_config_loads_scope_settings(self):
        cfg = {
            "scope": {
                "allowed_cidrs": ["10.10.0.0/16"],
                "require_explicit_authorization": True,
            }
        }
        guard = ScopeGuard.from_config(cfg)
        guard._audit_log = ScopeGuard(audit_log_path=self.audit_log)._audit_log
        guard.authorize("10.10.5.5")
        with self.assertRaises(ScopeViolation):
            guard.authorize("172.16.0.1")

    def test_invalid_cidr_in_config_does_not_crash(self):
        guard = ScopeGuard(
            allowed_cidrs=["not-a-cidr", "10.0.0.0/8"],
            audit_log_path=self.audit_log,
        )
        guard.authorize("10.0.0.1")


if __name__ == "__main__":
    unittest.main()
