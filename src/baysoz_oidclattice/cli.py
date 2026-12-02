"""CLI for baysoz-oidclattice by Baysöz Labs <baysozlabs@proton.me>."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from . import __author__, __email__, __version__
from .analyzer import analyze_path
from .models import Severity
from .render import render_json, render_text
from .sarif import write_sarif


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="baysoz-oidclattice",
        description=(
            "Offline GitHub Actions OIDC trust-policy conformance oracle with deterministic "
            "SARIF CI gates. Built by Baysöz Labs <baysozlabs@proton.me>."
        ),
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"baysoz-oidclattice {__version__} — {__author__} <{__email__}>",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    scan = sub.add_parser(
        "scan", help="Scan a repository or directory for OIDC trust-policy findings"
    )
    scan.add_argument(
        "path", nargs="?", default=".", help="Path to scan (default: current directory)"
    )
    scan.add_argument("--format", choices=["text", "json"], default="text", help="Output format")
    scan.add_argument(
        "--sarif", dest="sarif", default=None, help="Write SARIF 2.1.0 report to path"
    )
    scan.add_argument(
        "--fail-on",
        choices=[s.value for s in Severity],
        default="high",
        help="Exit non-zero when findings at or above this severity exist (default: high)",
    )
    scan.add_argument(
        "--no-fail",
        action="store_true",
        help="Always exit 0 unless an execution error occurs",
    )

    rules = sub.add_parser("rules", help="List detection rules")
    rules.add_argument("--format", choices=["text", "json"], default="text")
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.command == "rules":
        return _cmd_rules(args)
    if args.command == "scan":
        return _cmd_scan(args)
    parser.print_help()
    return 2


def _cmd_rules(args: argparse.Namespace) -> int:
    from .rules import RULES

    rows = [
        {
            "id": r.rule_id,
            "severity": r.severity.value,
            "title": r.title,
            "description": r.description,
            "remediation": r.remediation,
        }
        for r in RULES.values()
    ]
    if args.format == "json":
        import json

        payload = {"tool": "baysoz-oidclattice", "version": __version__, "rules": rows}
        json.dump(payload, sys.stdout, indent=2)
        sys.stdout.write("\n")
    else:
        print(f"baysoz-oidclattice v{__version__} — {__author__} <{__email__}>")
        for r in rows:
            print(f"{r['id']} [{r['severity']}] {r['title']}: {r['description']}")
    return 0


def _cmd_scan(args: argparse.Namespace) -> int:
    root = Path(args.path).resolve()
    if not root.exists():
        print(f"error: path does not exist: {root}", file=sys.stderr)
        return 2
    findings = analyze_path(root)
    if args.format == "json":
        sys.stdout.write(render_json(findings, str(root)))
    else:
        print(render_text(findings, str(root)))
    if args.sarif:
        write_sarif(findings, root, Path(args.sarif).resolve())
    if args.no_fail:
        return 0
    threshold = Severity(args.fail_on).rank
    failed = any(f.severity.rank >= threshold for f in findings)
    return 1 if failed else 0


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
