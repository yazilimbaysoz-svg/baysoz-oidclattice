"""SARIF tests for baysoz-oidclattice by Baysöz Labs <baysozlabs@proton.me>."""

from __future__ import annotations

import json
from pathlib import Path

from baysoz_oidclattice.analyzer import analyze_path
from baysoz_oidclattice.sarif import to_sarif
from tests.conftest import write_policy


def test_sarif_shape(ws: Path):
    write_policy(
        ws,
        "trust.json",
        {
            "RoleName": "DeployRole",
            "AssumeRolePolicyDocument": {
                "Version": "2012-10-17",
                "Statement": [
                    {
                        "Effect": "Allow",
                        "Principal": {
                            "Federated": (
                                "arn:aws:iam::123456789012:oidc-provider/"
                                "token.actions.githubusercontent.com"
                            )
                        },
                        "Action": "sts:AssumeRoleWithWebIdentity",
                        "Condition": {
                            "StringLike": {
                                "token.actions.githubusercontent.com:sub": "repo:acme/example:*"
                            }
                        },
                    }
                ],
            },
        },
    )
    findings = analyze_path(ws)
    sarif = to_sarif(findings, ws)
    assert sarif["version"] == "2.1.0"
    run = sarif["runs"][0]
    assert run["tool"]["driver"]["name"] == "baysoz-oidclattice"
    assert run["tool"]["driver"]["organization"] == "Baysöz Labs"
    assert run["results"]
    # Ensure JSON serializable
    json.dumps(sarif)
