"""
Unified Module Contract for AegisScan Strategic v4.0.

Defines ``ModuleMetadata``, ``ModuleResult``, and the abstract ``ScanModule``
base class so every assessment module shares a consistent lifecycle,
metadata declaration, timeout configuration, error isolation, and
ScopeGuard enforcement.
"""

from abc import ABC, abstractmethod
from dataclasses import dataclass, field
import time
from typing import Any, Dict, List, Optional

from core.base import BaseScanner
from core.config import Config
from core.models import Finding
from core.scope import ScopeGuard, ScopeViolation


@dataclass(frozen=True)
class ModuleMetadata:
    """Static metadata describing a scanner module's contract."""

    name: str
    version: str = "1.0.0"
    category: str = "general"
    description: str = ""
    requires_tools: List[str] = field(default_factory=list)
    requires_root: bool = False
    timeout_seconds: int = 30


@dataclass
class ModuleResult:
    """Standardized execution result returned by ``ScanModule.execute``."""

    module_name: str
    target: str
    success: bool
    findings: List[Finding] = field(default_factory=list)
    error: Optional[str] = None
    duration_seconds: float = 0.0
    degraded: bool = False
    metadata: Dict[str, Any] = field(default_factory=dict)


class ScanModule(BaseScanner, ABC):
    """
    Abstract base class for AegisScan assessment modules.

    Subclasses must define ``metadata`` and implement ``run(target)``.
    Callers should invoke ``execute(...)`` so ScopeGuard authorization,
    timing, exception isolation, and Finding normalization are guaranteed.
    """

    metadata: ModuleMetadata = ModuleMetadata(name="base")

    def __init__(self, target: str) -> None:
        super().__init__(target)

    def is_available(self) -> bool:
        """Return True if all required external tools for this module exist."""
        return all(self._check_tool(tool) for tool in self.metadata.requires_tools)

    @abstractmethod
    def run(self, target: Optional[str] = None) -> List[Finding]:
        """Execute the module's core logic and return normalized Findings."""
        raise NotImplementedError

    def execute(
        self,
        target: Optional[str] = None,
        scope_guard: Optional[ScopeGuard] = None,
        operator_consented: bool = False,
        timeout: Optional[int] = None,
    ) -> ModuleResult:
        """
        Execute this module safely within ScopeGuard and lifecycle boundaries.

        Note: ``ScopeViolation`` is a security boundary and is NEVER caught.
        Other module exceptions are isolated into ``ModuleResult(success=False)``.
        """
        effective_target = target or self.target
        if scope_guard is None:
            scope_guard = ScopeGuard.from_config(Config._yaml_config)

        # Security boundary: modules cannot bypass ScopeGuard.
        scope_guard.authorize(effective_target, operator_consented=operator_consented)

        self._active_timeout = (
            timeout
            if timeout is not None
            else (self.metadata.timeout_seconds or Config.get_default_timeout())
        )

        start = time.monotonic()
        degraded = not self.is_available()

        try:
            raw_findings = self.run(effective_target)
            normalized: List[Finding] = []
            for item in raw_findings or []:
                if isinstance(item, Finding):
                    normalized.append(item)
                elif isinstance(item, dict):
                    item_copy = dict(item)
                    item_copy.setdefault("target", effective_target)
                    item_copy.setdefault("source_module", self.metadata.name)
                    normalized.append(Finding.from_dict(item_copy))
                else:
                    raise TypeError(
                        f"Module '{self.metadata.name}' returned unsupported finding type: {type(item)}"
                    )

            return ModuleResult(
                module_name=self.metadata.name,
                target=effective_target,
                success=True,
                findings=normalized,
                duration_seconds=round(time.monotonic() - start, 4),
                degraded=degraded,
            )
        except ScopeViolation:
            raise
        except Exception as exc:
            self.logger.error(
                "[MODULE:%s] Execution failed: %s",
                self.metadata.name,
                exc,
                exc_info=True,
            )
            return ModuleResult(
                module_name=self.metadata.name,
                target=effective_target,
                success=False,
                findings=[],
                error=str(exc),
                duration_seconds=round(time.monotonic() - start, 4),
                degraded=degraded,
            )


__all__ = ["ModuleMetadata", "ModuleResult", "ScanModule"]
