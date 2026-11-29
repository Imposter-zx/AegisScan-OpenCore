"""
Authentication module for AegisScan Strategic v4.0 REST API.

Security model
--------------
* JWT tokens are signed with AEGISCAN_API_SECRET (HS256, 60-min expiry).
* Passwords are hashed with bcrypt — never stored or logged in plain text.
* User credentials are loaded exclusively from environment variables at
  startup.  No default passwords exist in source code.
* Call ``initialize_users()`` once at application startup *after* env vars
  are set.  The API will refuse requests that arrive before initialisation.
"""

import os
import logging
import secrets
from datetime import datetime, timedelta
from functools import wraps
from typing import Any, Dict, Optional

import bcrypt
import jwt
from flask import g, jsonify, request

from core.config import Config

_logger = logging.getLogger("AegisScan.Auth")

# ---------------------------------------------------------------------------
# JWT configuration
# ---------------------------------------------------------------------------

ALGORITHM = "HS256"
ACCESS_TOKEN_EXPIRE_MINUTES = 60

# Single source of truth for the signing key.
# Config.get_api_secret() emits a warning when the env var is absent.
SECRET_KEY: str = Config.get_api_secret()

# ---------------------------------------------------------------------------
# User store
# ---------------------------------------------------------------------------

# Populated at runtime by initialize_users().  Never pre-filled with defaults.
_USERS: Dict[str, Dict[str, Any]] = {}


def initialize_users() -> None:
    """
    Load user credentials from environment variables and populate the
    in-memory user store.

    Must be called once at application startup, *after* environment
    variables (or .env) have been loaded.

    Required env vars
    ~~~~~~~~~~~~~~~~~
    AEGISCAN_ADMIN_USERNAME   (default: "admin")
    AEGISCAN_ADMIN_PASSWORD   (required, no default)

    Optional additional accounts
    ~~~~~~~~~~~~~~~~~~~~~~~~~~~~
    AEGISCAN_OPERATOR_PASSWORD  → role "operator" with scan:read + scan:write
    AEGISCAN_VIEWER_PASSWORD    → role "viewer"   with scan:read

    Raises
    ------
    RuntimeError
        If AEGISCAN_ADMIN_PASSWORD is not set.
    """
    global _USERS

    admin_password = os.environ.get("AEGISCAN_ADMIN_PASSWORD", "")
    if not admin_password:
        raise RuntimeError(
            "AEGISCAN_ADMIN_PASSWORD is required but not set.  "
            "Copy .env.example to .env, set a strong password, and restart."
        )

    admin_username = os.environ.get("AEGISCAN_ADMIN_USERNAME", "admin")

    users: Dict[str, Dict[str, Any]] = {
        admin_username: {
            "username": admin_username,
            "hashed_password": hash_password(admin_password),
            "role": "admin",
            "permissions": ["scan:read", "scan:write", "admin:all"],
        }
    }

    # Optional operator account
    operator_password = os.environ.get("AEGISCAN_OPERATOR_PASSWORD", "")
    if operator_password:
        users["operator"] = {
            "username": "operator",
            "hashed_password": hash_password(operator_password),
            "role": "operator",
            "permissions": ["scan:read", "scan:write"],
        }

    # Optional viewer account
    viewer_password = os.environ.get("AEGISCAN_VIEWER_PASSWORD", "")
    if viewer_password:
        users["viewer"] = {
            "username": "viewer",
            "hashed_password": hash_password(viewer_password),
            "role": "viewer",
            "permissions": ["scan:read"],
        }

    _USERS = users
    _logger.info(
        "[AUTH] User store initialised with %d account(s): %s",
        len(_USERS),
        list(_USERS.keys()),
    )


def get_users() -> Dict[str, Dict[str, Any]]:
    """
    Return the current user store.

    Raises
    ------
    RuntimeError
        If ``initialize_users()`` has not been called yet.
    """
    if not _USERS:
        raise RuntimeError(
            "Authentication has not been initialised.  "
            "Call initialize_users() at application startup."
        )
    return _USERS


def _reset_users_for_testing() -> None:
    """
    Reset the user store to empty.  Intended for use in test teardown
    via monkeypatch — never call in production code.
    """
    global _USERS
    _USERS = {}


# ---------------------------------------------------------------------------
# Password utilities
# ---------------------------------------------------------------------------


def hash_password(password: str) -> str:
    """Hash *password* with bcrypt.  Returns a UTF-8 string."""
    return bcrypt.hashpw(password.encode("utf-8"), bcrypt.gensalt()).decode("utf-8")


def verify_password(plain_password: str, hashed_password: str) -> bool:
    """Verify *plain_password* against a stored bcrypt hash."""
    return bcrypt.checkpw(
        plain_password.encode("utf-8"), hashed_password.encode("utf-8")
    )


# ---------------------------------------------------------------------------
# Token utilities
# ---------------------------------------------------------------------------


def create_access_token(
    data: Dict[str, Any],
    expires_delta: Optional[timedelta] = None,
) -> str:
    """Create and return a signed JWT access token."""
    to_encode = data.copy()
    expire = datetime.utcnow() + (
        expires_delta if expires_delta else timedelta(minutes=ACCESS_TOKEN_EXPIRE_MINUTES)
    )
    to_encode["exp"] = expire
    return jwt.encode(to_encode, SECRET_KEY, algorithm=ALGORITHM)


def verify_token(token: str) -> Optional[Dict[str, Any]]:
    """
    Decode and verify *token*.  Returns the payload dict on success,
    or None if the token is invalid or expired.
    """
    try:
        return jwt.decode(token, SECRET_KEY, algorithms=[ALGORITHM])
    except jwt.ExpiredSignatureError:
        _logger.debug("[AUTH] Token rejected — expired.")
        return None
    except jwt.PyJWTError as exc:
        _logger.debug("[AUTH] Token rejected — %s", exc)
        return None


# ---------------------------------------------------------------------------
# Request-context helpers
# ---------------------------------------------------------------------------


def get_current_user() -> Optional[Dict[str, Any]]:
    """Return the user stored in the Flask request context, or None."""
    return getattr(g, "current_user", None)


# ---------------------------------------------------------------------------
# Auth decorators
# ---------------------------------------------------------------------------


def require_auth(permission_or_func=None):
    """
    Decorator that enforces JWT authentication and optional permission check.

    Usage::

        @require_auth                   # authentication only
        def my_view(): ...

        @require_auth("scan:write")     # authentication + permission
        def my_write_view(): ...

    Returns 401 when no valid token is present.
    Returns 403 when the token is valid but the permission is not held.
    Returns 503 when the auth system has not been initialised.
    """

    def _make_wrapper(f, permission: Optional[str]):
        @wraps(f)
        def decorated(*args, **kwargs):
            # Refuse requests if users have not been loaded
            if not _USERS:
                return (
                    jsonify(
                        {
                            "error": "Authentication system not initialised.",
                            "detail": (
                                "AEGISCAN_ADMIN_PASSWORD is not set.  "
                                "Configure credentials and restart the server."
                            ),
                        }
                    ),
                    503,
                )

            # Extract Bearer token
            auth_header = request.headers.get("Authorization", "")
            if not auth_header:
                return jsonify({"error": "Authorization header required."}), 401

            parts = auth_header.split(" ", 1)
            if len(parts) != 2 or parts[0].lower() != "bearer":
                return (
                    jsonify({"error": "Invalid authorization header. Use Bearer <token>."}),
                    401,
                )

            payload = verify_token(parts[1])
            if payload is None:
                return jsonify({"error": "Invalid or expired token."}), 401

            username = payload.get("sub", "")
            users = get_users()
            if username not in users:
                return jsonify({"error": "User not found."}), 401

            user = users[username]

            # Optional permission check
            if permission:
                perms = user.get("permissions", [])
                if permission not in perms and "admin:all" not in perms:
                    return jsonify({"error": "Insufficient permissions."}), 403

            g.current_user = user
            return f(*args, **kwargs)

        return decorated

    # Support both @require_auth and @require_auth("perm")
    if callable(permission_or_func):
        # Used without parentheses: @require_auth
        return _make_wrapper(permission_or_func, permission=None)

    # Used with parentheses: @require_auth("scan:write")
    def decorator(f):
        return _make_wrapper(f, permission=permission_or_func)

    return decorator


def optional_auth(f):
    """
    Decorator for optional authentication.  Populates ``g.current_user``
    when a valid token is present, but does not block unauthenticated requests.
    """

    @wraps(f)
    def decorated(*args, **kwargs):
        auth_header = request.headers.get("Authorization", "")
        if auth_header:
            parts = auth_header.split(" ", 1)
            if len(parts) == 2 and parts[0].lower() == "bearer":
                payload = verify_token(parts[1])
                if payload:
                    username = payload.get("sub", "")
                    try:
                        users = get_users()
                        if username in users:
                            g.current_user = users[username]
                    except RuntimeError:
                        pass  # Auth not initialised — treat as unauthenticated
        return f(*args, **kwargs)

    return decorated


# ---------------------------------------------------------------------------
# API-key utilities (structural placeholder — not wired to any route yet)
# ---------------------------------------------------------------------------


def generate_api_key() -> str:
    """Generate a cryptographically secure API key."""
    return secrets.token_urlsafe(32)


# ---------------------------------------------------------------------------
# Public exports
# ---------------------------------------------------------------------------

__all__ = [
    "initialize_users",
    "get_users",
    "hash_password",
    "verify_password",
    "create_access_token",
    "verify_token",
    "get_current_user",
    "require_auth",
    "optional_auth",
    "generate_api_key",
    "SECRET_KEY",
    "ALGORITHM",
    "ACCESS_TOKEN_EXPIRE_MINUTES",
]
