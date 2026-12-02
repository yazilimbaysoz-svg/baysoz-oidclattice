"""Adversarial tests for baysoz-oidclattice by Baysöz Labs <baysozlabs@proton.me>."""

from __future__ import annotations

from pathlib import Path

from baysoz_oidclattice.analyzer import analyze_path
from tests.conftest import write_policy, write_workflow


def test_malformed_yaml_does_not_crash(ws: Path):
    (ws / ".github" / "workflows" / "bad.yml").write_text(":\n  - :\n  bad: [", encoding="utf-8")
    (ws / "infra" / "bad.json").write_text("{not json", encoding="utf-8")
    findings = analyze_path(ws)
    assert isinstance(findings, list)


def test_non_oidc_workflow_ignored(ws: Path):
    write_workflow(
        ws,
        "ci.yml",
        """
name: CI
on: push
jobs:
  test:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - run: pytest -q
""",
    )
    assert analyze_path(ws) == []


def test_azure_federated_credential_parsed(ws: Path):
    write_policy(
        ws,
        "azure.json",
        {
            "name": "gha-prod",
            "issuer": "https://token.actions.githubusercontent.com",
            "subject": "repo:acme/example:*",
            "audiences": ["api://AzureADTokenExchange"],
        },
    )
    findings = analyze_path(ws)
    assert any(f.rule_id == "OL001" for f in findings)


def test_gcp_attribute_condition_parsed(ws: Path):
    write_policy(
        ws,
        "gcp.json",
        {
            "name": "gh-provider",
            "issuerUri": "https://token.actions.githubusercontent.com",
            "attributeCondition": "assertion.repository=='acme/example'",
            "attributeMapping": {"google.subject": "assertion.sub"},
        },
    )
    findings = analyze_path(ws)
    # Has subject-like condition; should not crash and should not report OL002
    assert all(f.rule_id != "OL002" for f in findings)
