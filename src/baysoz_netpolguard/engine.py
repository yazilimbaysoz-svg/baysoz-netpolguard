"""Scan engine for baysoz-netpolguard.

Baysöz Labs <baysozlabs@proton.me>
"""

from __future__ import annotations

from pathlib import Path

from .loader import load_policies
from .models import Finding, ScanResult, Severity
from .rules import RULES, evaluate_policies


def scan_path(path: str | Path) -> ScanResult:
    policies, files, parse_errors = load_policies(path)
    findings: list[Finding] = []

    for err in parse_errors:
        # Parse errors are surfaced as synthetic findings tied to the file.
        path_str = err.split(": YAML parse error:", 1)[0]
        findings.append(
            Finding(
                rule_id="NPG000",
                severity=Severity.ERROR,
                message=err,
                path=path_str,
                resource="(parse)",
                namespace="(unknown)",
                line=1,
                remediation="Fix YAML syntax so the policy can be analyzed.",
                evidence={},
            )
        )

    findings.extend(evaluate_policies(policies))
    findings.sort(key=lambda f: f.sort_key())
    return ScanResult(
        findings=findings,
        policies_scanned=len(policies),
        files_scanned=len(files),
        rules_evaluated=len(RULES),
    )
