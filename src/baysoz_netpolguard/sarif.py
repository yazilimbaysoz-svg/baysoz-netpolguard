"""SARIF 2.1.0 output for netpolguard.

Baysöz Labs <baysozlabs@proton.me>
"""

from __future__ import annotations

import json
from typing import Any

from . import __version__
from .models import ScanResult, Severity
from .rules import RULES

_SARIF_LEVEL = {
    Severity.ERROR: "error",
    Severity.WARNING: "warning",
    Severity.NOTE: "note",
}


def to_sarif(result: ScanResult) -> dict[str, Any]:
    rules = []
    for rid, meta in sorted(RULES.items()):
        rules.append(
            {
                "id": rid,
                "name": rid,
                "shortDescription": {"text": meta["title"]},
                "fullDescription": {"text": meta["description"]},
                "help": {"text": meta["remediation"]},
                "defaultConfiguration": {"level": _SARIF_LEVEL[Severity(meta["severity"])]},
                "properties": {"security-severity": _security_severity(meta["severity"])},
            }
        )
    rules.sort(key=lambda r: r["id"])

    results = []
    for f in result.findings:
        results.append(
            {
                "ruleId": f.rule_id,
                "level": _SARIF_LEVEL[f.severity],
                "message": {"text": f.message},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": f.path},
                            "region": {"startLine": max(1, f.line)},
                        }
                    }
                ],
                "properties": {
                    "resource": f.resource,
                    "namespace": f.namespace,
                    "remediation": f.remediation,
                    "evidence": f.evidence,
                },
            }
        )

    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "baysoz-netpolguard",
                        "version": __version__,
                        "informationUri": (
                    "https://github.com/yazilimbaysoz-svg/baysoz-netpolguard"
                ),
                        "rules": rules,
                        "organization": "Baysöz Labs",
                    }
                },
                "invocations": [
                    {
                        "executionSuccessful": True,
                        "properties": {
                            "policiesScanned": result.policies_scanned,
                            "filesScanned": result.files_scanned,
                            "rulesEvaluated": result.rules_evaluated,
                        },
                    }
                ],
                "results": results,
            }
        ],
    }


def render_sarif(result: ScanResult) -> str:
    return json.dumps(to_sarif(result), indent=2, ensure_ascii=False) + "\n"


def _security_severity(severity: str) -> str:
    mapping = {"error": "8.0", "warning": "5.0", "note": "2.0"}
    return mapping.get(severity, "5.0")
