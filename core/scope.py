"""
ScopeGuard — strict scan-target authorization boundary.

Design principles
-----------------
* Default deny: every target is blocked unless it appears in a configured
  allowed CIDR range (or resolves to loopback, which is always permitted
  for local lab use).
* External targets (non-loopback, non-private) additionally require
  ``operator_consented=True`` — mapped to ``--i-have-authorization`` at
  the CLI or ``"i_have_authorization": true`` in the API request body.
* All authorization decisions are written to an append-only audit log.
* A ``ScopeViolation`` exception is raised on any denied access; callers
  must never silently swallow it.

This is a security boundary, not a suggestion.
"""

import ipaddress
import logging
import socket
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, List, Optional


class ScopeViolation(Exception):
    """Raised when a scan target is not within the authorized scope."""


class ScopeGuard:
    """
    Enforces strict per-target authorization.

    Allowed-network resolution order
    ~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~
    1. Loopback (127.0.0.0/8, ::1/128) — always permitted, hard-coded.
    2. ``allowed_cidrs`` supplied via constructor or ``from_config()``.

    For targets outside step 1 that resolve to a *public* IP address,
    ``require_explicit_authorization=True`` (the default) also demands
    ``operator_consented=True``.

    Parameters
    ----------
    allowed_cidrs:
        List of CIDR strings the operator explicitly authorizes.
        Invalid entries are logged and skipped.
    require_explicit_authorization:
        When *True*, external (non-private) targets in allowed_cidrs still
        need the operator consent flag.  Defaults to True.
    audit_log_path:
        File path for the append-only scope-decision log.
    """

    # Loopback ranges are always safe for local testing — no config needed.
    _ALWAYS_ALLOWED: List[ipaddress.IPv4Network] = [
        ipaddress.ip_network("127.0.0.0/8"),
        ipaddress.ip_network("::1/128"),
    ]

    def __init__(
        self,
        allowed_cidrs: Optional[List[str]] = None,
        require_explicit_authorization: bool = True,
        audit_log_path: str = "audit.log",
    ) -> None:
        self._logger = logging.getLogger("AegisScan.ScopeGuard")
        self._require_explicit_authorization = require_explicit_authorization
        self._audit_log = Path(audit_log_path)

        # Build the full allowed-network list
        self._allowed_networks: List[ipaddress._BaseNetwork] = list(self._ALWAYS_ALLOWED)
        for cidr in (allowed_cidrs or []):
            try:
                self._allowed_networks.append(
                    ipaddress.ip_network(cidr, strict=False)
                )
            except ValueError as exc:
                self._logger.error(
                    "[SCOPE] Invalid CIDR in scope configuration '%s': %s — skipped.",
                    cidr,
                    exc,
                )

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------

    @classmethod
    def from_config(cls, config_dict: Dict) -> "ScopeGuard":
        """
        Construct a ScopeGuard from the parsed ``config.yaml`` dictionary.

        Expected structure::

            scope:
              allowed_cidrs:
                - "192.168.1.0/24"
              require_explicit_authorization: true
        """
        scope_cfg = config_dict.get("scope", {})
        return cls(
            allowed_cidrs=scope_cfg.get("allowed_cidrs", []),
            require_explicit_authorization=scope_cfg.get(
                "require_explicit_authorization", True
            ),
        )

    def authorize(self, target: str, operator_consented: bool = False) -> None:
        """
        Authorize *target* for scanning.

        Raises ``ScopeViolation`` with an actionable message if the target
        is not within the configured scope.  Returns ``None`` on success so
        it can be used as a gate::

            scope_guard.authorize(target)        # raises on failure
            engine.run()                         # only reached if authorized

        Parameters
        ----------
        target:
            Hostname, IP address, or URL to authorize.
        operator_consented:
            True when the operator explicitly stated they hold written
            authorization (``--i-have-authorization`` CLI flag or API field).

        Raises
        ------
        ScopeViolation
            If the target cannot be resolved, is not in allowed_cidrs, or is
            an external address without explicit operator consent.
        """
        host = self._extract_host(target)
        resolved = self._resolve(host)

        if resolved is None:
            self._audit("DENIED — resolution failed", target, resolved)
            raise ScopeViolation(
                f"Target '{target}' could not be resolved to an IP address. "
                "Verify the hostname is correct and reachable, then add its "
                "CIDR range to scope.allowed_cidrs in config.yaml."
            )

        in_scope = self._in_allowed_networks(resolved)
        is_external = not (resolved.is_loopback or resolved.is_private)

        if not in_scope:
            self._audit("DENIED — out of scope", target, resolved)
            raise ScopeViolation(
                f"Target '{target}' (resolved: {resolved}) is not within the "
                "configured scope.  Add its CIDR range to scope.allowed_cidrs "
                "in config.yaml before scanning."
            )

        if is_external and self._require_explicit_authorization and not operator_consented:
            self._audit("DENIED — external, no explicit authorization", target, resolved)
            raise ScopeViolation(
                f"Target '{target}' (resolved: {resolved}) is an external address. "
                "External targets require the --i-have-authorization flag (CLI) or "
                "\"i_have_authorization\": true (API) to confirm you hold written, "
                "signed authorization to scan this target."
            )

        self._audit("AUTHORIZED", target, resolved)

    # ------------------------------------------------------------------
    # Private helpers
    # ------------------------------------------------------------------

    @staticmethod
    def _extract_host(target: str) -> str:
        """Strip URL scheme, path, and port from *target*."""
        return (
            target
            .replace("http://", "")
            .replace("https://", "")
            .split("/")[0]
            .split(":")[0]
            .strip()
        )

    @staticmethod
    def _resolve(host: str) -> Optional[ipaddress.IPv4Address]:
        """Resolve *host* to an ``ip_address`` object; return None on failure."""
        try:
            return ipaddress.ip_address(host)
        except ValueError:
            pass
        try:
            return ipaddress.ip_address(socket.gethostbyname(host))
        except (socket.gaierror, ValueError, OSError):
            return None

    def _in_allowed_networks(self, ip: ipaddress._BaseAddress) -> bool:
        """Return True if *ip* belongs to any network in the allow-list."""
        for net in self._allowed_networks:
            try:
                if ip in net:
                    return True
            except TypeError:
                # IPv4/IPv6 mismatch — not a match, continue
                continue
        return False

    def _audit(
        self,
        decision: str,
        target: str,
        resolved: Optional[ipaddress._BaseAddress],
    ) -> None:
        """Append a scope decision to the audit log and emit a log line."""
        timestamp = datetime.now(timezone.utc).isoformat()
        ip_str = str(resolved) if resolved is not None else "unresolved"
        entry = (
            f"{timestamp} | SCOPE | {decision} "
            f"| target={target} | ip={ip_str}\n"
        )
        try:
            with self._audit_log.open("a", encoding="utf-8") as fh:
                fh.write(entry)
        except OSError as exc:
            self._logger.error("[SCOPE] Could not write audit log: %s", exc)

        level = logging.WARNING if "DENIED" in decision else logging.INFO
        self._logger.log(
            level, "[SCOPE] %s — target=%s ip=%s", decision, target, ip_str
        )
