"""CLI for baysoz-netpolguard.

Baysöz Labs <baysozlabs@proton.me>
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from . import __author__, __email__, __version__
from .engine import scan_path
from .models import ScanResult
from .render import render_json, render_text
from .rules import list_rules
from .sarif import render_sarif

BANNER = f"baysoz-netpolguard {__version__} — {__author__} <{__email__}>"


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="netpolguard",
        description=(
            "Offline Kubernetes NetworkPolicy conformance and security oracle with deterministic "
            "SARIF CI gates. Built by Baysöz Labs <baysozlabs@proton.me>."
        ),
        epilog=(
            f"Attribution: {__author__} <{__email__}> | "
            "https://github.com/yazilimbaysoz-svg/baysoz-netpolguard"
        ),
    )
    parser.add_argument("--version", action="version", version=BANNER)

    sub = parser.add_subparsers(dest="command", required=True)

    scan = sub.add_parser(
        "scan",
        help="Scan a file or directory of Kubernetes manifests for NetworkPolicy risks.",
        description=(
            "Scan NetworkPolicy YAML manifests and emit deterministic findings. "
            f"Built by {__author__} <{__email__}>."
        ),
    )
    scan.add_argument("path", help="Path to a YAML file or directory containing manifests.")
    scan.add_argument(
        "--format",
        choices=["text", "json", "sarif"],
        default="text",
        help="Output format (default: text).",
    )
    scan.add_argument(
        "--output",
        "-o",
        help="Write output to a file instead of stdout.",
    )
    scan.add_argument(
        "--fail-on",
        choices=["error", "warning", "never"],
        default="error",
        help="Exit non-zero when findings at/above this severity exist (default: error).",
    )
    scan.add_argument(
        "--no-banner",
        action="store_true",
        help="Suppress the banner line in text output.",
    )

    rules_cmd = sub.add_parser("rules", help="List available rules.")
    rules_cmd.add_argument(
        "--format", choices=["text", "json"], default="text", help="Output format."
    )

    return parser


def _should_fail(result: ScanResult, fail_on: str) -> bool:
    if fail_on == "never":
        return False
    if fail_on == "warning":
        return result.error_count > 0 or result.warning_count > 0
    return result.error_count > 0


def _render_scan(result: ScanResult, fmt: str, no_banner: bool) -> str:
    if fmt == "json":
        return render_json(result)
    if fmt == "sarif":
        return render_sarif(result)
    text = render_text(result)
    if no_banner:
        # remove first line (banner)
        parts = text.split("\n", 1)
        return parts[1] if len(parts) > 1 else text
    return text


def cmd_scan(args: argparse.Namespace) -> int:
    try:
        result = scan_path(args.path)
    except FileNotFoundError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    out = _render_scan(result, args.format, args.no_banner)
    if args.output:
        Path(args.output).write_text(out, encoding="utf-8")
    else:
        sys.stdout.write(out)

    return 1 if _should_fail(result, args.fail_on) else 0


def cmd_rules(args: argparse.Namespace) -> int:
    rules = list_rules()
    if args.format == "json":
        import json

        sys.stdout.write(json.dumps(rules, indent=2, ensure_ascii=False) + "\n")
    else:
        sys.stdout.write(f"{BANNER}\n\n")
        for r in rules:
            sys.stdout.write(f"{r['id']} [{r['severity']}] {r['title']}\n")
            sys.stdout.write(f"  {r['description']}\n")
            sys.stdout.write(f"  remediation: {r['remediation']}\n")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.command == "scan":
        return cmd_scan(args)
    if args.command == "rules":
        return cmd_rules(args)
    parser.print_help()
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
