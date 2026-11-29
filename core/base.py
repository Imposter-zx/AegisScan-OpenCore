import logging
import os
import re
import shlex
import shutil
import subprocess
from typing import Optional

from core.config import Config


class BaseScanner:
    """Base class providing input sanitization and hardened subprocess execution."""

    def __init__(self, target: str) -> None:
        self.target = target
        self.logger = logging.getLogger(f"AegisScan.{self.__class__.__name__}")

    def _stub_warn(self, feature: str) -> None:
        """
        Log a prominent warning that this feature is a stub.
        Called by any method that returns simulated / placeholder data
        instead of real results.  Never silently fabricate findings.
        """
        self.logger.warning(
            "[STUB] %s is not fully implemented and returns no real data. "
            "Do NOT rely on these results for any security assessment.",
            feature,
        )

    def _check_tool(self, tool_name: str) -> bool:
        """
        Return True if *tool_name* is available on PATH, False otherwise.
        Logs an informational message when the tool is missing so operators
        know why a capability is unavailable.
        """
        available = shutil.which(tool_name) is not None
        if not available:
            self.logger.info(
                "[TOOL] '%s' not found on PATH — related capabilities are disabled. "
                "Install %s to enable this feature.",
                tool_name,
                tool_name,
            )
        return available

    def sanitize_input(self, input_str: str) -> str:
        """Allowlist-based sanitization. Only allows hostname/IP characters."""
        if not input_str:
            return ""
        return re.sub(r"[^a-zA-Z0-9\.\-]", "", input_str)

    def execute_hardened(
        self,
        cmd,
        tool_name: Optional[str] = None,
        timeout: Optional[int] = None,
    ) -> str:
        """
        Hardened subprocess execution layer.
        1. Verifies tool integrity when configured.
        2. Prevents shell=True.
        3. Blocks shell metacharacters in arguments.
        4. Enforces an execution timeout.
        """
        if tool_name and tool_name in Config.TOOL_INTEGRITY:
            resolved_path = shutil.which(tool_name) or tool_name
            if not Config.verify_tool_integrity(
                resolved_path, Config.TOOL_INTEGRITY[tool_name]
            ):
                self.logger.critical(
                    "[INTEGRITY FAILURE] Tool %s failed integrity check.", tool_name
                )
                return "INTEGRITY_FAIL"

        effective_timeout = timeout if timeout is not None else Config.get_default_timeout()

        try:
            if isinstance(cmd, str):
                cmd = shlex.split(cmd)

            for part in cmd:
                if any(c in part for c in [";", "&", "|", ">", "<", "$"]):
                    self.logger.error("[BLOCKED] Illegal character in command: %s", part)
                    return "SECURITY_BLOCK"

            self.logger.debug("Hardened execution call: %s", " ".join(cmd))
            result = subprocess.run(
                cmd,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                universal_newlines=True,
                timeout=effective_timeout,
                check=False,
            )
            return result.stdout if result.stdout else result.stderr
        except subprocess.TimeoutExpired:
            self.logger.error(
                "[TIMEOUT] Command '%s' exceeded %ss timeout.",
                tool_name or cmd[0],
                effective_timeout,
            )
            return "TIMEOUT"
        except Exception as exc:
            self.logger.error("Execution Error: %s", exc)
            return ""
