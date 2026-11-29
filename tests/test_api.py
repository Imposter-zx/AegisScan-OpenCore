"""Tests for Phase 0 API authentication, RBAC, and scope enforcement."""

import os
import pathlib
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import api.auth as auth
from api.server import active_scans, app


class TestAPISecurityPhase0(unittest.TestCase):
    """Verify API auth, RBAC, no hardcoded creds, and scope enforcement."""

    def setUp(self):
        app.config["TESTING"] = True
        self.client = app.test_client()
        active_scans.clear()
        auth._reset_users_for_testing()

    def tearDown(self):
        auth._reset_users_for_testing()
        active_scans.clear()

    def test_no_hardcoded_demo_passwords_in_auth_source(self):
        src = pathlib.Path("api/auth.py").read_text(encoding="utf-8")
        for forbidden in ("admin123", "operator123", "viewer123", "MOCK_USERS"):
            self.assertNotIn(forbidden, src)

    def test_initialize_users_requires_admin_password(self):
        with patch.dict(os.environ, {}, clear=True):
            with self.assertRaises(RuntimeError):
                auth.initialize_users()

    def test_health_is_public(self):
        resp = self.client.get("/health")
        self.assertEqual(resp.status_code, 200)
        self.assertEqual(resp.get_json()["status"], "healthy")

    def test_login_returns_503_before_initialization(self):
        resp = self.client.post(
            "/auth/login", json={"username": "admin", "password": "secret"}
        )
        self.assertEqual(resp.status_code, 503)

    def test_scan_endpoints_require_auth(self):
        with patch.dict(
            os.environ, {"AEGISCAN_ADMIN_PASSWORD": "StrongTestPassword!9"}
        ):
            auth.initialize_users()
        self.assertEqual(self.client.get("/scans").status_code, 401)
        self.assertEqual(self.client.get("/scan/abc123").status_code, 401)
        self.assertEqual(self.client.delete("/scan/abc123").status_code, 401)
        self.assertEqual(
            self.client.post("/scan", json={"target": "127.0.0.1"}).status_code, 401
        )

    def _init_and_login(self, username="admin", password="StrongTestPassword!9"):
        env = {
            "AEGISCAN_ADMIN_USERNAME": "admin",
            "AEGISCAN_ADMIN_PASSWORD": "StrongTestPassword!9",
            "AEGISCAN_VIEWER_PASSWORD": "ViewerTestPassword!9",
        }
        with patch.dict(os.environ, env):
            auth.initialize_users()
        pw = env["AEGISCAN_VIEWER_PASSWORD"] if username == "viewer" else password
        resp = self.client.post(
            "/auth/login", json={"username": username, "password": pw}
        )
        self.assertEqual(resp.status_code, 200)
        return resp.get_json()["access_token"]

    def test_login_invalid_password_returns_401(self):
        with patch.dict(
            os.environ, {"AEGISCAN_ADMIN_PASSWORD": "StrongTestPassword!9"}
        ):
            auth.initialize_users()
        resp = self.client.post(
            "/auth/login", json={"username": "admin", "password": "wrong"}
        )
        self.assertEqual(resp.status_code, 401)

    def test_viewer_cannot_start_scan(self):
        token = self._init_and_login(username="viewer")
        resp = self.client.post(
            "/scan",
            json={"target": "127.0.0.1"},
            headers={"Authorization": f"Bearer {token}"},
        )
        self.assertEqual(resp.status_code, 403)

    def test_out_of_scope_target_blocked_with_403(self):
        token = self._init_and_login()
        resp = self.client.post(
            "/scan",
            json={"target": "8.8.8.8"},
            headers={"Authorization": f"Bearer {token}"},
        )
        self.assertEqual(resp.status_code, 403)
        self.assertIn("Scope violation", resp.get_json()["error"])

    @patch("api.server._run_scan_async")
    def test_in_scope_loopback_scan_accepted_with_secure_id(self, mock_runner):
        token = self._init_and_login()
        resp = self.client.post(
            "/scan",
            json={"target": "127.0.0.1", "mode": "audit", "mission": "RECON"},
            headers={"Authorization": f"Bearer {token}"},
        )
        self.assertEqual(resp.status_code, 202)
        scan_id = resp.get_json()["scan_id"]
        # secrets.token_hex(8) produces 16 hex chars
        self.assertEqual(len(scan_id), 16)


if __name__ == "__main__":
    unittest.main()
