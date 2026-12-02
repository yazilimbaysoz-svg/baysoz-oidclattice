"""Rule registry for baysoz-oidclattice by Baysöz Labs <baysozlabs@proton.me>."""

from __future__ import annotations

from dataclasses import dataclass

from .models import Severity


@dataclass(frozen=True, slots=True)
class Rule:
    rule_id: str
    severity: Severity
    title: str
    description: str
    remediation: str


RULES: dict[str, Rule] = {
    r.rule_id: r
    for r in [
        Rule(
            "OL001",
            Severity.CRITICAL,
            "Wildcard OIDC subject",
            (
                "Trust policy allows a wildcard subject, permitting any GitHub workflow "
                "identity to assume the role."
            ),
            "Pin trust to exact repository, branch/environment, and workflow claims.",
        ),
        Rule(
            "OL002",
            Severity.HIGH,
            "Missing subject condition",
            "OIDC trust policy lacks a subject/repository identity constraint.",
            "Add a subject or repository condition restricting which workflows can authenticate.",
        ),
        Rule(
            "OL003",
            Severity.HIGH,
            "Overbroad repository subject",
            (
                "Subject allows any ref or workflow in a repository without "
                "environment/branch scoping."
            ),
            "Scope subjects to protected refs, environments, or job_workflow_ref where supported.",
        ),
        Rule(
            "OL004",
            Severity.MEDIUM,
            "Missing audience constraint",
            "Trust policy does not constrain the OIDC audience/authorized party claim.",
            "Require the expected audience value for the cloud provider federation endpoint.",
        ),
        Rule(
            "OL005",
            Severity.HIGH,
            "Workflow requests id-token without matching trust policy",
            (
                "A GitHub Actions workflow requests id-token permissions but no scanned "
                "trust policy matches its expected claims."
            ),
            "Add a matching trust policy or remove unnecessary id-token permissions.",
        ),
        Rule(
            "OL006",
            Severity.MEDIUM,
            "Workflow missing id-token permission for OIDC action",
            "A workflow uses a cloud OIDC login action but does not declare id-token: write.",
            "Declare permissions.id-token: write at workflow or job scope for OIDC federation.",
        ),
        Rule(
            "OL007",
            Severity.CRITICAL,
            "Unpinned cloud OIDC action",
            "Cloud login action is referenced by mutable tag/branch instead of a full commit SHA.",
            "Pin actions to a full-length commit SHA and track updates with Dependabot/Renovate.",
        ),
        Rule(
            "OL008",
            Severity.HIGH,
            "Broad wildcard condition operator",
            "Trust policy uses wildcard/string-like matching where exact match is possible.",
            "Prefer exact string equality for sub/aud/repository claims; avoid wildcard operators.",
        ),
        Rule(
            "OL009",
            Severity.MEDIUM,
            "Pull-request subject allowed",
            (
                "Trust policy allows pull_request subjects, which are attacker-influenced "
                "in many contexts."
            ),
            (
                "Restrict federation to protected branches, environments, or trusted "
                "reusable workflows."
            ),
        ),
        Rule(
            "OL010",
            Severity.LOW,
            "Environment or ref claim not observable from workflow",
            "Trust policy requires environment/ref claims that no scanned workflow declares.",
            (
                "Align workflow environments/refs with trust-policy conditions or remove "
                "stale policy paths."
            ),
        ),
    ]
}
