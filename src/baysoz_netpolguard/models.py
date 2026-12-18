"""Data models for netpolguard findings and policy summaries.

Baysöz Labs <baysozlabs@proton.me>
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Any


class Severity(str, Enum):
    ERROR = "error"
    WARNING = "warning"
    NOTE = "note"


@dataclass(frozen=True)
class Finding:
    rule_id: str
    severity: Severity
    message: str
    path: str
    resource: str
    namespace: str
    line: int = 1
    remediation: str = ""
    evidence: dict[str, Any] = field(default_factory=dict)

    def sort_key(self) -> tuple[str, str, str, int, str]:
        return (self.path, self.namespace, self.resource, self.line, self.rule_id)


@dataclass
class PolicyDoc:
    path: str
    index: int
    raw: dict[str, Any]
    name: str
    namespace: str
    pod_selector: dict[str, Any]
    policy_types: list[str]
    ingress: list[dict[str, Any]]
    egress: list[dict[str, Any]]
    line: int = 1

    @property
    def resource_id(self) -> str:
        ns = self.namespace or "default"
        return f"{ns}/{self.name}"


@dataclass
class ScanResult:
    findings: list[Finding]
    policies_scanned: int
    files_scanned: int
    rules_evaluated: int

    @property
    def ok(self) -> bool:
        return not any(f.severity == Severity.ERROR for f in self.findings)

    @property
    def error_count(self) -> int:
        return sum(1 for f in self.findings if f.severity == Severity.ERROR)

    @property
    def warning_count(self) -> int:
        return sum(1 for f in self.findings if f.severity == Severity.WARNING)

    @property
    def note_count(self) -> int:
        return sum(1 for f in self.findings if f.severity == Severity.NOTE)
