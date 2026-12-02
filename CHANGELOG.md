# Changelog

All notable changes to **baysoz-oidclattice** by Baysöz Labs <baysozlabs@proton.me> are documented in this file.

## [0.1.0] - 2026-12-02

### Added
- Initial release of `baysoz-oidclattice`, an offline GitHub Actions OIDC trust-policy conformance oracle.
- Workflow parser for GitHub Actions OIDC signals (`id-token` permissions, AWS/GCP/Azure login actions).
- Trust-policy parser for AWS IAM trust JSON, Azure federated credentials, and GCP Workload Identity provider conditions.
- Deterministic rule engine with 10 rules covering wildcard subjects, missing constraints, unpinned actions, pull-request subjects, and workflow-policy alignment.
- Text, JSON, and SARIF 2.1.0 outputs for CI gating.
- Pytest suite, Ruff linting, and Semgrep-compatible security posture.
