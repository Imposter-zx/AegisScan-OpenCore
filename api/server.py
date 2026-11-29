"""
REST API for AegisScan Strategic v4.0.

Security hardening applied in Phase 0
--------------------------------------
* All scan-management routes now require authentication.
* Debug mode is driven by AEGISCAN_API_DEBUG env var (default: off).
* Flask binds to 127.0.0.1 by default; override with AEGISCAN_API_HOST.
* Scan IDs use secrets.token_hex — not MD5 of predictable inputs.
* JWT secret is read from Config.get_api_secret() — single source of truth.
* Scope enforcement runs before every scan is accepted.
* Users are loaded from environment variables via initialize_users().
"""

import logging
import os
import secrets
import sys
import threading
import time
from typing import Any, Dict

from flask import Flask, jsonify, request
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address

# Add project root to path so this module can be run directly.
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from core.config import Config
from core.mission import MissionTypes
from core.scope import ScopeGuard, ScopeViolation
from api.auth import (
    ACCESS_TOKEN_EXPIRE_MINUTES,
    SECRET_KEY,
    create_access_token,
    get_current_user,
    get_users,
    initialize_users,
    optional_auth,
    require_auth,
    verify_password,
    verify_token,
)

# ---------------------------------------------------------------------------
# Application setup
# ---------------------------------------------------------------------------

app = Flask(__name__)
app.logger.setLevel(logging.INFO)

# Flask session-cookie secret — distinct from the JWT signing key.
app.config["SECRET_KEY"] = SECRET_KEY

# Rate limiting — in-memory for single-node deployments.
# For multi-process / multi-node: switch storage_uri to "redis://..."
limiter = Limiter(
    app=app,
    key_func=get_remote_address,
    default_limits=["60 per minute", "5 per second"],
    storage_uri="memory://",
)

# ---------------------------------------------------------------------------
# Shared state
# ---------------------------------------------------------------------------

# Keyed by scan_id (secrets.token_hex(8)).
active_scans: Dict[str, Any] = {}
_active_engines: Dict[str, Any] = {}

# ScopeGuard singleton — initialised lazily on first scan request.
_scope_guard: ScopeGuard = None  # type: ignore[assignment]


def _get_scope_guard() -> ScopeGuard:
    """Return (or lazily initialise) the ScopeGuard from config.yaml."""
    global _scope_guard
    if _scope_guard is None:
        Config.load_yaml()
        _scope_guard = ScopeGuard.from_config(Config._yaml_config)
    return _scope_guard


# ---------------------------------------------------------------------------
# Background scan runner
# ---------------------------------------------------------------------------


def _run_scan_async(
    scan_id: str,
    target: str,
    mode: str,
    mission: str,
    depth: int,
    interval: int,
    output_format: str,
    stealth: bool,
    operator_consented: bool = False,
) -> None:
    """Execute a scan in a background thread."""
    # Import here to avoid circular imports at module load time.
    from core.engine import ScanningEngine

    try:
        engine = ScanningEngine(
            target=target,
            depth=depth,
            output_format=output_format,
            mode=mode,
            mission_type=getattr(MissionTypes, mission.upper(), MissionTypes.RECON),
            stealth=stealth,
            scope_guard=_get_scope_guard(),
            operator_consented=operator_consented,
        )
        _active_engines[scan_id] = engine
        active_scans[scan_id]["status"] = "running"

        if interval > 0:
            while (
                active_scans.get(scan_id, {}).get("status") == "running"
                and not engine.is_cancelled()
            ):
                engine.run()
                time.sleep(interval * 60)
        else:
            engine.run()

        if engine.is_cancelled():
            active_scans[scan_id]["status"] = "stopped"
        else:
            active_scans[scan_id]["status"] = "completed"
        active_scans[scan_id]["end_time"] = time.time()

    except Exception as exc:
        # Do not propagate internal detail in the status dict — log it instead.
        app.logger.error("Scan %s failed: %s", scan_id, exc, exc_info=True)
        active_scans[scan_id] = {"status": "failed", "error": "Scan failed — see server logs."}
    finally:
        _active_engines.pop(scan_id, None)


# ---------------------------------------------------------------------------
# Authentication endpoints
# ---------------------------------------------------------------------------


@app.route("/auth/login", methods=["POST"])
@limiter.limit("10 per minute")
def login():
    """Authenticate and return a JWT access token."""
    data = request.get_json(silent=True) or {}

    username = data.get("username", "").strip()
    password = data.get("password", "")

    if not username or not password:
        return jsonify({"error": "username and password are required."}), 400

    try:
        users = get_users()
    except RuntimeError:
        return (
            jsonify(
                {
                    "error": "Authentication system not ready.",
                    "detail": "AEGISCAN_ADMIN_PASSWORD is not configured.",
                }
            ),
            503,
        )

    user = users.get(username)
    if user is None or not verify_password(password, user["hashed_password"]):
        # Same response for unknown user and wrong password — prevents enumeration.
        return jsonify({"error": "Invalid credentials."}), 401

    token = create_access_token({"sub": username, "role": user["role"]})
    return jsonify(
        {
            "access_token": token,
            "token_type": "bearer",
            "expires_in": ACCESS_TOKEN_EXPIRE_MINUTES * 60,
            "user": {"username": user["username"], "role": user["role"]},
        }
    )


@app.route("/auth/token", methods=["POST"])
@require_auth
def refresh_token():
    """Refresh an existing JWT token."""
    user = get_current_user()
    new_token = create_access_token({"sub": user["username"], "role": user["role"]})
    return jsonify(
        {
            "access_token": new_token,
            "token_type": "bearer",
            "expires_in": ACCESS_TOKEN_EXPIRE_MINUTES * 60,
        }
    )


@app.route("/auth/me", methods=["GET"])
@require_auth
def get_current_user_info():
    """Return information about the authenticated user."""
    user = get_current_user()
    return jsonify(
        {
            "username": user["username"],
            "role": user["role"],
            "permissions": user.get("permissions", []),
        }
    )


# ---------------------------------------------------------------------------
# Health check (public — no auth required)
# ---------------------------------------------------------------------------


@app.route("/health", methods=["GET"])
def health_check():
    """Public health-check endpoint."""
    return jsonify({"status": "healthy", "service": "aegisscan-api"})


# ---------------------------------------------------------------------------
# Scan management endpoints — ALL require authentication
# ---------------------------------------------------------------------------


@app.route("/scan", methods=["POST"])
@limiter.limit("30 per minute")
@require_auth("scan:write")
def start_scan():
    """Start a new scan.  Requires scan:write permission."""
    data = request.get_json(silent=True) or {}

    target = data.get("target", "").strip()
    if not target:
        return jsonify({"error": "target is required."}), 400

    mode = data.get("mode", Config.MODE_AUDIT)
    mission = data.get("mission", "RECON")
    depth = data.get("depth", 1)
    interval = data.get("interval", 0)
    output_format = data.get("output_format", "json")
    stealth = data.get("stealth", False)
    i_have_authorization = data.get("i_have_authorization", False)

    # Validate operational mode.
    try:
        Config.validate_mode(mode)
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 400

    # Validate mission type.
    valid_missions = {MissionTypes.RECON, MissionTypes.VALIDATION, MissionTypes.EMULATION}
    if mission.upper() not in valid_missions:
        return (
            jsonify(
                {"error": f"Invalid mission. Choose from: {sorted(valid_missions)}"}
            ),
            400,
        )

    # Scope enforcement — target must be within configured authorized ranges.
    try:
        _get_scope_guard().authorize(target, operator_consented=i_have_authorization)
    except ScopeViolation as exc:
        return (
            jsonify(
                {
                    "error": "Scope violation — target is not within authorized scope.",
                    "detail": str(exc),
                }
            ),
            403,
        )

    scan_id = secrets.token_hex(8)
    active_scans[scan_id] = {
        "scan_id": scan_id,
        "status": "starting",
        "target": target,
        "mode": mode,
        "mission": mission,
        "start_time": time.time(),
    }

    thread = threading.Thread(
        target=_run_scan_async,
        args=(
            scan_id,
            target,
            mode,
            mission,
            depth,
            interval,
            output_format,
            stealth,
            i_have_authorization,
        ),
        daemon=True,
    )
    thread.start()

    return (
        jsonify(
            {
                "scan_id": scan_id,
                "status": "started",
                "target": target,
                "mode": mode,
                "mission": mission,
            }
        ),
        202,
    )


@app.route("/scan/<scan_id>", methods=["GET"])
@require_auth("scan:read")
def get_scan_status(scan_id: str):
    """Get the status of a specific scan.  Requires scan:read permission."""
    scan = active_scans.get(scan_id)
    if scan is None:
        return jsonify({"error": "Scan not found."}), 404
    return jsonify(scan)


@app.route("/scans", methods=["GET"])
@require_auth("scan:read")
def list_scans():
    """List all scans.  Requires scan:read permission."""
    return jsonify({"scans": active_scans})


@app.route("/scan/<scan_id>", methods=["DELETE"])
@require_auth("scan:write")
def stop_scan(scan_id: str):
    """Stop a running scan.  Requires scan:write permission."""
    scan = active_scans.get(scan_id)
    if scan is None:
        return jsonify({"error": "Scan not found."}), 404
    if scan.get("status") != "running":
        return jsonify({"error": "Scan is not currently running."}), 400
    active_scans[scan_id]["status"] = "stopped"
    engine = _active_engines.get(scan_id)
    if engine is not None:
        engine.cancel()
    return jsonify({"status": "stopped", "scan_id": scan_id})


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------

if __name__ == "__main__":
    # Load configuration before starting.
    Config.load_yaml()
    Config.validate_startup_config()

    # Fail fast if credentials are not configured — do not start without auth.
    initialize_users()

    app.run(
        host=os.environ.get("AEGISCAN_API_HOST", "127.0.0.1"),
        port=int(os.environ.get("AEGISCAN_API_PORT", "5000")),
        debug=Config.is_debug(),  # defaults to False — never True in production
    )
