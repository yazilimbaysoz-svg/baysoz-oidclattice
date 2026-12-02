# baysoz-oidclattice

[![CI](https://github.com/yazilimbaysoz-svg/baysoz-oidclattice/actions/workflows/ci.yml/badge.svg)](https://github.com/yazilimbaysoz-svg/baysoz-oidclattice/actions/workflows/ci.yml)
[![Python 3.13+](https://img.shields.io/badge/python-3.13%2B-blue.svg)](https://www.python.org/)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
[![SARIF](https://img.shields.io/badge/output-SARIF%202.1.0-green.svg)](https://docs.oasis-open.org/sarif/sarif/v2.1.0/sarif-v2.1.0.html)

Offline GitHub Actions OIDC trust-policy conformance oracle with deterministic SARIF CI gates.

Built by **Baysöz Labs** <baysozlabs@proton.me>.

## Why

OIDC removes long-lived cloud secrets from GitHub Actions, but unsafe trust policies can reintroduce the same blast radius: wildcard subjects, missing audience constraints, pull-request subjects, or stale policy drift. `baysoz-oidclattice` scans workflows and trust-policy artifacts offline, correlates claims, and fails CI on risky configurations.

## Features

- **Offline & deterministic:** no network calls, no cloud credentials, no telemetry.
- **Workflow OIDC signal parsing:** detects `id-token` permissions and AWS/GCP/Azure login actions.
- **Trust-policy parsing:** AWS IAM trust JSON, Azure federated credentials, GCP Workload Identity provider config.
- **Conformance rules:** wildcard subjects, missing audience/subject constraints, unpinned login actions, PR-subject exposure, workflow-policy alignment.
- **CI outputs:** human text, JSON, and SARIF 2.1.0.
- **Configurable gating:** `--fail-on critical|high|medium|low|info`.

## Install

```bash
uv venv
uv pip install -e .
```

For development:

```bash
uv pip install -e ".[dev]"
```

## Usage

```bash
# Scan current repository
baysoz-oidclattice scan .

# JSON output
baysoz-oidclattice scan . --format json

# Write SARIF for GitHub code scanning / CI artifacts
baysoz-oidclattice scan . --sarif results.sarif --fail-on high

# List rules
baysoz-oidclattice rules
```

## Real CLI Output

```text
$ baysoz-oidclattice --version
baysoz-oidclattice 0.1.0 — Baysöz Labs <baysozlabs@proton.me>

$ baysoz-oidclattice --help
usage: baysoz-oidclattice [-h] [--version] {scan,rules} ...

Offline GitHub Actions OIDC trust-policy conformance oracle with deterministic
SARIF CI gates. Built by Baysöz Labs <baysozlabs@proton.me>.

positional arguments:
  {scan,rules}
    scan        Scan a repository or directory for OIDC trust-policy findings
    rules       List detection rules

options:
  -h, --help    show this help message and exit
  --version     show program's version number and exit

$ baysoz-oidclattice scan examples/vulnerable --fail-on high
baysoz-oidclattice v0.1.0 — Baysöz Labs <baysozlabs@proton.me>
Scan target: /path/to/repo/examples/vulnerable
Findings: 5 (critical=2, high=2, medium=1, low=0, info=0)
Status: FAIL — findings detected.
- [CRITICAL] OL007 .github/workflows/deploy.yml:1 Job 'deploy' uses unpinned OIDC action 'aws-actions/configure-aws-credentials@v4'.
  remediation: Pin actions to a full-length commit SHA and track updates with Dependabot/Renovate.
- [CRITICAL] OL001 infra/trust.json:1 Trust policy 'DeployRole' allows wildcard subject 'repo:acme/example:*'.
  remediation: Pin trust to exact repository, branch/environment, and workflow claims.
- [HIGH] OL005 .github/workflows/deploy.yml:1 Job 'deploy' requests/uses OIDC but no scanned trust policy matches its claims.
  remediation: Add a matching trust policy or remove unnecessary id-token permissions.
- [HIGH] OL008 infra/trust.json:1 Trust policy 'DeployRole' uses wildcard string matching in conditions.
  remediation: Prefer exact string equality for sub/aud/repository claims; avoid wildcard operators.
- [MEDIUM] OL004 infra/trust.json:1 AWS trust policy 'DeployRole' does not constrain the OIDC audience claim.
  remediation: Require the expected audience value for the cloud provider federation endpoint.
```

## Architecture

```mermaid
flowchart LR
    W[.github/workflows] --> WP[Workflow Parser]
    T[Trust Policy JSON/YAML] --> TP[Trust Parser]
    WP --> A[Analyzer]
    TP --> A
    A --> R[Rules OL001-OL010]
    R --> O[Text/JSON/SARIF]
```

See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) for details.

## Rules

| ID | Severity | Description |
|----|----------|-------------|
| OL001 | Critical | Wildcard OIDC subject |
| OL002 | High | Missing subject condition |
| OL003 | High | Overbroad repository subject |
| OL004 | Medium | Missing audience constraint |
| OL005 | High | OIDC workflow has no matching trust policy |
| OL006 | Medium | OIDC action missing `id-token: write` permission |
| OL007 | Critical | Unpinned cloud OIDC action |
| OL008 | High | Broad wildcard condition operator |
| OL009 | Medium | Pull-request subject allowed |
| OL010 | Low | Trust policy claim not observable from workflows |

## Development

```bash
uv venv
uv pip install -e ".[dev]"
uv run pytest -q
uv run ruff check --select E,F,W,S,B .
uv run semgrep --config p/default --error .
```

## Security

See [SECURITY.md](SECURITY.md). Report vulnerabilities to **Baysöz Labs <baysozlabs@proton.me>**.

## License

MIT — Copyright (c) 2026 Baysöz Labs <baysozlabs@proton.me>. See [LICENSE](LICENSE).
