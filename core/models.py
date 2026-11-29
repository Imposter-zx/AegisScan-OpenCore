"""
Canonical data models for AegisScan Strategic v4.0.

Provides a unified, validated ``Finding`` model so all scanner modules,
validators, intelligence engines, and reporters share a single contract.
"""

from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
import json
from typing import Any, Dict, List, Optional
import uuid


class Severity(str, Enum):
    """Normalized finding severity levels."""

    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"
    INFO = "INFO"

    @classmethod
    def from_value(cls, value: Any) -> "Severity":
        """Normalize a string or Severity enum into a valid Severity."""
        if isinstance(value, cls):
            return value
        if isinstance(value, str):
            normalized = value.strip().upper()
            for member in cls:
                if member.value == normalized:
                    return member
        raise ValueError(
            f"Invalid severity '{value}'. Must be one of: {[m.value for m in cls]}"
        )


class Confidence(str, Enum):
    """Normalized finding confidence levels."""

    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"
    UNVERIFIED = "UNVERIFIED"

    @classmethod
    def from_value(cls, value: Any) -> "Confidence":
        """Normalize a string or Confidence enum into a valid Confidence."""
        if isinstance(value, cls):
            return value
        if isinstance(value, str):
            normalized = value.strip().upper()
            for member in cls:
                if member.value == normalized:
                    return member
        raise ValueError(
            f"Invalid confidence '{value}'. Must be one of: {[m.value for m in cls]}"
        )


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _new_finding_id() -> str:
    return str(uuid.uuid4())


@dataclass
class Finding:
    """
    Canonical security finding representation.

    All scanner modules should emit ``Finding`` instances (or dicts convertible
    via ``Finding.from_dict``) rather than ad-hoc dictionaries.
    """

    title: str
    description: str
    target: str
    category: str = "generic"
    severity: Severity = Severity.INFO
    confidence: Confidence = Confidence.UNVERIFIED
    validated: bool = False
    source_module: str = "unknown"
    id: str = field(default_factory=_new_finding_id)
    timestamp: str = field(default_factory=_utc_now_iso)
    evidence: List[str] = field(default_factory=list)
    cve_ids: List[str] = field(default_factory=list)
    cwe_ids: List[str] = field(default_factory=list)
    remediation: str = ""
    mitre_attack: str = "T1595"
    metadata: Dict[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        if not isinstance(self.title, str) or not self.title.strip():
            raise ValueError("Finding 'title' must be a non-empty string.")
        if not isinstance(self.description, str):
            raise ValueError("Finding 'description' must be a string.")
        if not isinstance(self.target, str) or not self.target.strip():
            raise ValueError("Finding 'target' must be a non-empty string.")
        if not isinstance(self.category, str) or not self.category.strip():
            raise ValueError("Finding 'category' must be a non-empty string.")
        if not isinstance(self.source_module, str) or not self.source_module.strip():
            raise ValueError("Finding 'source_module' must be a non-empty string.")
        if not isinstance(self.id, str) or not self.id.strip():
            raise ValueError("Finding 'id' must be a non-empty string.")

        self.title = self.title.strip()
        self.target = self.target.strip()
        self.category = self.category.strip()
        self.source_module = self.source_module.strip()
        self.severity = Severity.from_value(self.severity)
        self.confidence = Confidence.from_value(self.confidence)
        self.validated = bool(self.validated)

        self.evidence = self._validate_str_list("evidence", self.evidence)
        self.cve_ids = self._validate_str_list("cve_ids", self.cve_ids)
        self.cwe_ids = self._validate_str_list("cwe_ids", self.cwe_ids)

        if self.remediation is None:
            self.remediation = ""
        elif not isinstance(self.remediation, str):
            raise ValueError("Finding 'remediation' must be a string.")

        if not isinstance(self.mitre_attack, str) or not self.mitre_attack.strip():
            self.mitre_attack = "T1595"

        if self.metadata is None:
            self.metadata = {}
        elif not isinstance(self.metadata, dict):
            raise ValueError("Finding 'metadata' must be a dictionary.")

    @staticmethod
    def _validate_str_list(field_name: str, value: Any) -> List[str]:
        if value is None:
            return []
        if isinstance(value, str):
            return [value] if value else []
        if not isinstance(value, list) or not all(isinstance(item, str) for item in value):
            raise ValueError(f"Finding '{field_name}' must be a list of strings.")
        return list(value)

    def to_dict(self) -> Dict[str, Any]:
        """Serialize the finding into a JSON-compatible dictionary."""
        return {
            "id": self.id,
            "title": self.title,
            "description": self.description,
            "target": self.target,
            "category": self.category,
            "type": self.category,  # backward-compatible alias for legacy reporters
            "severity": self.severity.value,
            "confidence": self.confidence.value,
            "validated": self.validated,
            "source_module": self.source_module,
            "component": self.source_module,  # backward-compatible alias for MITRE lookup
            "timestamp": self.timestamp,
            "evidence": list(self.evidence),
            "cve_ids": list(self.cve_ids),
            "cwe_ids": list(self.cwe_ids),
            "remediation": self.remediation,
            "mitre_attack": self.mitre_attack,
            "metadata": dict(self.metadata),
        }

    def to_json(self) -> str:
        """Serialize the finding to a JSON string."""
        return json.dumps(self.to_dict())

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "Finding":
        """
        Deserialize a dictionary (canonical or legacy dict) into a ``Finding``.

        Raises ``ValueError`` if required fields are missing or invalid.
        """
        if not isinstance(data, dict):
            raise ValueError("Finding data must be a dictionary.")

        title = data.get("title")
        target = data.get("target")
        if not title or not isinstance(title, str):
            raise ValueError("Finding 'title' is required and must be a non-empty string.")
        if not target or not isinstance(target, str):
            raise ValueError("Finding 'target' is required and must be a non-empty string.")

        description = data.get("description", "")
        if description is None:
            description = ""

        category = data.get("category") or data.get("type") or "generic"
        source_module = (
            data.get("source_module")
            or data.get("component")
            or data.get("engine")
            or "unknown"
        )

        kwargs: Dict[str, Any] = {
            "title": title,
            "description": description,
            "target": target,
            "category": category,
            "severity": data.get("severity", Severity.INFO),
            "confidence": data.get("confidence", Confidence.UNVERIFIED),
            "validated": data.get("validated", False),
            "source_module": source_module,
            "evidence": data.get("evidence", []),
            "cve_ids": data.get("cve_ids", []),
            "cwe_ids": data.get("cwe_ids", []),
            "remediation": data.get("remediation") or "",
            "mitre_attack": data.get("mitre_attack") or "T1595",
            "metadata": data.get("metadata") or {},
        }
        if "id" in data and data["id"]:
            kwargs["id"] = data["id"]
        if "timestamp" in data and data["timestamp"]:
            kwargs["timestamp"] = data["timestamp"]

        return cls(**kwargs)

    @classmethod
    def from_json(cls, raw: str) -> "Finding":
        """Deserialize a JSON string into a ``Finding``."""
        try:
            data = json.loads(raw)
        except json.JSONDecodeError as exc:
            raise ValueError(f"Invalid Finding JSON: {exc}") from exc
        return cls.from_dict(data)


__all__ = ["Finding", "Severity", "Confidence"]
