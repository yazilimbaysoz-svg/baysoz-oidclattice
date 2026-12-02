"""Report rendering for baysoz-oidclattice by Baysöz Labs <baysozlabs@proton.me>."""

from __future__ import annotations

import json

from . import __author__, __email__, __version__
from .models import Finding, Severity


def render_text(findings: list[Finding], scanned: str) -> str:
    counts = {s.value: 0 for s in Severity}
    for f in findings:
        counts[f.severity.value] += 1
    lines = [
        f"baysoz-oidclattice v{__version__} — {__author__} <{__email__}>",
        f"Scan target: {scanned}",
        (
            f"Findings: {len(findings)} "
            f"(critical={counts['critical']}, high={counts['high']}, "
            f"medium={counts['medium']}, low={counts['low']}, info={counts['info']})"
        ),
    ]
    if not findings:
        lines.append("Status: PASS — no OIDC trust-policy conformance findings.")
        return "\n".join(lines)
    lines.append("Status: FAIL — findings detected.")
    for f in findings:
        lines.append(
            f"- [{f.severity.value.upper()}] {f.rule_id} {f.file}:{f.line} {f.message}"
        )
        if f.remediation:
            lines.append(f"  remediation: {f.remediation}")
    return "\n".join(lines)


def render_json(findings: list[Finding], scanned: str) -> str:
    payload = {
        "tool": "baysoz-oidclattice",
        "version": __version__,
        "author": __author__,
        "email": __email__,
        "scanned": scanned,
        "summary": summarize(findings),
        "findings": [f.to_dict() for f in findings],
    }
    return json.dumps(payload, indent=2, sort_keys=True) + "\n"


def summarize(findings: list[Finding]) -> dict[str, int]:
    counts = {s.value: 0 for s in Severity}
    for f in findings:
        counts[f.severity.value] += 1
    counts["total"] = len(findings)
    return counts
