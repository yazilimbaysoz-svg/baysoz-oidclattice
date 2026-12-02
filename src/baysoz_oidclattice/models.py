"""Data models for baysoz-oidclattice by Baysöz Labs <baysozlabs@proton.me>."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Any


class Severity(str, Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"

    @property
    def sarif_level(self) -> str:
        if self in {Severity.CRITICAL, Severity.HIGH}:
            return "error"
        if self is Severity.MEDIUM:
            return "warning"
        return "note"

    @property
    def rank(self) -> int:
        return {
            Severity.CRITICAL: 5,
            Severity.HIGH: 4,
            Severity.MEDIUM: 3,
            Severity.LOW: 2,
            Severity.INFO: 1,
        }[self]


@dataclass(slots=True)
class Finding:
    rule_id: str
    severity: Severity
    message: str
    file: str
    line: int = 1
    col: int = 1
    end_line: int | None = None
    end_col: int | None = None
    remediation: str = ""
    evidence: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "rule_id": self.rule_id,
            "severity": self.severity.value,
            "message": self.message,
            "file": self.file,
            "line": self.line,
            "col": self.col,
            "end_line": self.end_line,
            "end_col": self.end_col,
            "remediation": self.remediation,
            "evidence": self.evidence,
        }


@dataclass(slots=True)
class WorkflowClaim:
    workflow_file: str
    job: str
    uses_oidc: bool
    provider: str  # aws|gcp|azure|unknown
    subjects: list[str]
    audiences: list[str]
    environments: list[str]
    refs: list[str]
    job_workflow_refs: list[str]
    permissions: dict[str, Any]
    evidence: dict[str, Any] = field(default_factory=dict)


@dataclass(slots=True)
class TrustPolicy:
    file: str
    provider: str  # aws|gcp|azure
    name: str
    subjects: list[str]
    audiences: list[str]
    conditions: dict[str, Any]
    raw: dict[str, Any] = field(default_factory=dict)
