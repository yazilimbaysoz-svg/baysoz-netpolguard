"""Human and JSON renderers for scan results.

Baysöz Labs <baysozlabs@proton.me>
"""

from __future__ import annotations

import json
from typing import Any

from . import __author__, __email__, __version__
from .models import ScanResult


def render_text(result: ScanResult) -> str:
    lines: list[str] = []
    lines.append(f"baysoz-netpolguard v{__version__} — {__author__} <{__email__}>")
    lines.append(
        f"Scanned {result.policies_scanned} NetworkPolicy object(s) across "
        f"{result.files_scanned} file(s) with {result.rules_evaluated} rule(s)."
    )
    lines.append("")
    if not result.findings:
        lines.append("PASS: no findings.")
        return "\n".join(lines) + "\n"

    for f in result.findings:
        lines.append(
            f"[{f.severity.value.upper()}] {f.rule_id} {f.resource} {f.path}:{f.line} - {f.message}"
        )
        if f.remediation:
            lines.append(f"  remediation: {f.remediation}")
    lines.append("")
    lines.append(
        f"Summary: {result.error_count} error(s), {result.warning_count} warning(s), "
        f"{result.note_count} note(s). Status: {'FAIL' if not result.ok else 'PASS'}"
    )
    return "\n".join(lines) + "\n"


def to_json(result: ScanResult) -> dict[str, Any]:
    return {
        "tool": "baysoz-netpolguard",
        "version": __version__,
        "author": __author__,
        "email": __email__,
        "summary": {
            "policies_scanned": result.policies_scanned,
            "files_scanned": result.files_scanned,
            "rules_evaluated": result.rules_evaluated,
            "errors": result.error_count,
            "warnings": result.warning_count,
            "notes": result.note_count,
            "ok": result.ok,
        },
        "findings": [
            {
                "rule_id": f.rule_id,
                "severity": f.severity.value,
                "message": f.message,
                "path": f.path,
                "resource": f.resource,
                "namespace": f.namespace,
                "line": f.line,
                "remediation": f.remediation,
                "evidence": f.evidence,
            }
            for f in result.findings
        ],
    }


def render_json(result: ScanResult) -> str:
    return json.dumps(to_json(result), indent=2, ensure_ascii=False) + "\n"
