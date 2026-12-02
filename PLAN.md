# PLAN — baysoz-oidclattice

**Project:** baysoz-oidclattice  
**Owner:** Baysöz Labs <baysozlabs@proton.me>  
**Status:** v0.1.0 implemented

## Problem

GitHub Actions OIDC removes long-lived cloud secrets, but teams routinely deploy overbroad trust policies (`repo:org/*:*`, wildcard subjects, missing audience checks) or unpinned login actions. Existing general-purpose workflow scanners detect some workflow smells, but there is a gap for an offline, deterministic oracle that correlates workflow OIDC claims with cloud trust-policy documents and emits CI/SARIF gates.

## Goals

- Parse GitHub Actions workflows for OIDC usage signals.
- Parse AWS/Azure/GCP trust policy artifacts offline.
- Detect dangerous trust-policy shapes and workflow-policy mismatches.
- Emit text/JSON/SARIF for CI.
- Ship with tests, docs, and zero-defect quality gates.

## Non-Goals

- Live cloud API verification.
- Full Terraform/HCL evaluation.
- Automatic remediation or policy mutation.
- LLM-based analysis.

## Architecture

| Module | Responsibility |
|--------|----------------|
| `workflows.py` | Parse `.github/workflows` for OIDC claims/actions/permissions |
| `trust.py` | Parse AWS/Azure/GCP trust documents |
| `rules.py` | Rule registry and remediation metadata |
| `analyzer.py` | Deterministic finding generation and alignment checks |
| `sarif.py` | SARIF 2.1.0 output |
| `render.py` | Human/JSON reports |
| `cli.py` | CLI entrypoint and gating |

## Milestones

- [x] Market research and scope selection
- [x] Core models/parsers/analyzer
- [x] CLI + SARIF
- [x] Test suite and adversarial fixtures
- [x] Docs, CI, packaging
- [ ] v0.2: richer Terraform plan/HCL parsing and reusable workflow resolution
