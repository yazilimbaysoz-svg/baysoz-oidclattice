"""Analyzer tests for baysoz-oidclattice by Baysöz Labs <baysozlabs@proton.me>."""

from __future__ import annotations

from pathlib import Path

from baysoz_oidclattice.analyzer import analyze_path
from tests.conftest import write_policy, write_workflow


def ids(findings):
    return {f.rule_id for f in findings}


def test_detects_wildcard_and_missing_audience(ws: Path):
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
    got = ids(findings)
    assert "OL001" in got
    assert "OL004" in got
    assert "OL008" in got


def test_clean_pinned_workflow_with_matching_policy(ws: Path):
    write_workflow(
        ws,
        "deploy.yml",
        """
name: Deploy
on:
  push:
    branches: [main]
permissions:
  contents: read
jobs:
  deploy:
    runs-on: ubuntu-latest
    permissions:
      id-token: write
      contents: read
    environment: prod
    steps:
      - uses: aws-actions/configure-aws-credentials@b47578312673ae6fa5b5096b330d9fbac3d116df
        with:
          role-to-assume: arn:aws:iam::123456789012:role/DeployRole
          aws-region: us-east-1
""",
    )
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
                            "StringEquals": {
                                "token.actions.githubusercontent.com:aud": "sts.amazonaws.com",
                                "token.actions.githubusercontent.com:sub": (
                                    "repo:acme/example:environment:prod"
                                ),
                            }
                        },
                    }
                ],
            },
        },
    )
    findings = analyze_path(ws)
    assert not ids(findings), findings


def test_unpinned_action_and_missing_id_token(ws: Path):
    write_workflow(
        ws,
        "deploy.yml",
        """
name: Deploy
on: push
jobs:
  deploy:
    runs-on: ubuntu-latest
    steps:
      - uses: azure/login@v2
""",
    )
    got = ids(analyze_path(ws))
    assert "OL007" in got
    assert "OL006" in got


def test_pull_request_subject_flagged(ws: Path):
    write_policy(
        ws,
        "trust.json",
        {
            "RoleName": "PRRole",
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
                            "StringEquals": {
                                "token.actions.githubusercontent.com:aud": "sts.amazonaws.com",
                                "token.actions.githubusercontent.com:sub": (
                                    "repo:acme/example:pull_request"
                                ),
                            }
                        },
                    }
                ],
            },
        },
    )
    got = ids(analyze_path(ws))
    assert "OL009" in got


def test_no_policy_for_oidc_workflow(ws: Path):
    write_workflow(
        ws,
        "deploy.yml",
        """
name: Deploy
on: push
jobs:
  deploy:
    runs-on: ubuntu-latest
    permissions:
      id-token: write
      contents: read
    steps:
      - uses: google-github-actions/auth@b7e8a2b1b6e2f5f2b5f6f2d5b5e5f5d5b5e5f5d5
        with:
          workload_identity_provider: >-
            projects/123/locations/global/workloadIdentityPools/p/providers/p
""",
    )
    got = ids(analyze_path(ws))
    assert "OL005" in got
