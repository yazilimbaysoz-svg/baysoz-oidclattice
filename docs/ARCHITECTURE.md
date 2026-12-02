# Architecture — baysoz-oidclattice

**Baysöz Labs** <baysozlabs@proton.me>

## Overview

`baysoz-oidclattice` is an offline static conformance oracle for GitHub Actions OIDC trust policies. It ingests workflow YAML and trust-policy artifacts, normalizes them into internal models, evaluates deterministic rules, and emits text/JSON/SARIF reports.

## Design Principles

- **Offline-first:** no network, cloud APIs, or telemetry.
- **Deterministic:** same input yields same output ordering and rule IDs.
- **Defensive parsing:** malformed files are ignored; scan continues.
- **Minimal dependencies:** PyYAML only at runtime.
- **CI-native:** SARIF 2.1.0 output and configurable severity gate.

## Component Diagram

```mermaid
flowchart TD
    A[Scan Root] --> B[Workflow Parser]
    A --> C[Trust Policy Parser]
    B --> D[WorkflowClaim models]
    C --> E[TrustPolicy models]
    D --> F[Analyzer / Rule Engine]
    E --> F
    F --> G[Findings]
    G --> H[Text / JSON Renderer]
    G --> I[SARIF 2.1.0 Writer]
    G --> J[CLI Exit Gate]
```

## Modules

| Module | Purpose |
|--------|---------|
| `models.py` | Dataclasses for findings, workflow claims, trust policies, severities |
| `rules.py` | Stable rule registry (OL001-OL010) with remediation metadata |
| `workflows.py` | Parses `.github/workflows/*.{yml,yaml}`; extracts OIDC actions, permissions, refs, environments |
| `trust.py` | Parses JSON/YAML trust artifacts for AWS/Azure/GCP OIDC federation |
| `analyzer.py` | Applies rules, correlates claims to trust policies, dedupes/sorts findings |
| `sarif.py` | Converts findings to SARIF 2.1.0 |
| `render.py` | Human-readable and JSON report formatting |
| `cli.py` | Argparse CLI: `scan`, `rules`, `--version`, gating, SARIF output |

## Rule Model

Rules are identified by stable IDs (`OLxxx`). Each finding includes severity, file, message, remediation, and evidence. Exit code is controlled by `--fail-on` (default `high`).

## Data Flow

1. `cli.scan` resolves target path.
2. `workflows.parse_workflows` collects OIDC-related workflow jobs.
3. `trust.parse_trust_policies` collects trust-policy documents.
4. `analyzer.analyze_path` emits findings.
5. Renderers/SARIF writer serialize output.
6. CLI exits 0/1 based on severity threshold.

## Threat Model / Limitations

- Static analysis cannot prove runtime cloud IAM effectiveness.
- Terraform HCL is not fully evaluated; JSON/YAML trust artifacts are supported.
- Subject inference from git remote is best-effort; absence of git config reduces alignment precision.
- GCP attribute conditions are treated as opaque strings; semantic CEL evaluation is out of scope for v0.1.

## Extension Points

- Add Terraform plan JSON / HCL parsing.
- Add reusable workflow resolution and `job_workflow_ref` claim modeling.
- Add policy allowlists/suppressions with expiry.
- Add live AWS/Azure/GCP verification mode behind explicit opt-in.
