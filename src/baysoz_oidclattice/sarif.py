"""SARIF output for baysoz-oidclattice by Baysöz Labs <baysozlabs@proton.me>."""

from __future__ import annotations

import json
from pathlib import Path

from . import __version__
from .models import Finding
from .rules import RULES


def to_sarif(findings: list[Finding], root: Path) -> dict:
    rules = []
    seen = set()
    for f in findings:
        if f.rule_id in seen:
            continue
        seen.add(f.rule_id)
        rule = RULES[f.rule_id]
        rules.append(
            {
                "id": rule.rule_id,
                "name": rule.title,
                "shortDescription": {"text": rule.title},
                "fullDescription": {"text": rule.description},
                "help": {"text": rule.remediation, "markdown": rule.remediation},
                "defaultConfiguration": {"level": f.severity.sarif_level},
                "properties": {"severity": f.severity.value},
            }
        )
    results = []
    for f in findings:
        phys = {
            "artifactLocation": {"uri": _rel(f.file, root)},
            "region": {"startLine": max(1, f.line), "startColumn": max(1, f.col)},
        }
        if f.end_line:
            phys["region"]["endLine"] = f.end_line
        if f.end_col:
            phys["region"]["endColumn"] = f.end_col
        results.append(
            {
                "ruleId": f.rule_id,
                "level": f.severity.sarif_level,
                "message": {"text": f.message},
                "locations": [{"physicalLocation": phys}],
                "properties": {"remediation": f.remediation, **f.evidence},
            }
        )
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "baysoz-oidclattice",
                        "version": __version__,
                        "informationUri": "https://github.com/yazilimbaysoz-svg/baysoz-oidclattice",
                        "organization": "Baysöz Labs",
                        "rules": rules,
                    }
                },
                "results": results,
            }
        ],
    }


def write_sarif(findings: list[Finding], root: Path, output: Path) -> None:
    output.write_text(json.dumps(to_sarif(findings, root), indent=2) + "\n", encoding="utf-8")


def _rel(file: str, root: Path) -> str:
    p = Path(file)
    if not p.is_absolute():
        return file.replace("\\", "/")
    try:
        return str(p.relative_to(root)).replace("\\", "/")
    except Exception:
        return str(p).replace("\\", "/")
