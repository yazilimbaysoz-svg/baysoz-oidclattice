# Market Research — baysoz-oidclattice

**Author:** Baysöz Labs <baysozlabs@proton.me>  
**Date:** 2026-12-02

## Executive Summary

GitHub Actions is the dominant CI/CD system for open-source and enterprise delivery. GitHub's 2026 security roadmap explicitly targets Actions supply-chain hardening: dependency locking, execution protections, scoped secrets, and stricter trust boundaries. At the same time, recent incidents (tj-actions, reviewdog, Trivy, Nx, Ultralytics, LiteLLM-style token theft chains) show that CI workflow identity and credentials are primary attack surfaces.

OIDC is the recommended replacement for long-lived cloud secrets, but it introduces a new failure mode: **overbroad trust policies**. A workflow that can mint an OIDC token is only as safe as the cloud-side trust conditions (`sub`, `aud`, repository, environment, workflow ref). Teams need an offline, CI-friendly oracle that can prove trust-policy conformance before merge.

## Ecosystem Signals

| Signal | Evidence | Implication |
|--------|----------|-------------|
| GitHub Actions supply-chain attacks are active | GitHub Blog 2026 roadmap cites tj-actions/changed-files, Nx, trivy-action incidents | CI identity and dependency trust must be auditable |
| OIDC trust misconfiguration is common | GitHub Well-Architected recommends exact `sub`/claim matching, immutable identifiers, env scoping | Teams need automated checks for trust-policy drift |
| Mutable action refs remain risky | OWASP GitHub Actions Cheat Sheet, GitHub docs, Wiz, Aikido all recommend SHA pinning | OIDC login actions must be pinned like any sensitive dependency |
| Existing scanners focus on workflow YAML | `zizmor` (7.2k stars, Rust) and `actionlint` (4.4k stars, Go) are strong workflow scanners | Gap: correlate workflow claims with cloud trust-policy files |
| Small niche tools exist but immature | `ActionScope` (2 stars, Python) maps AWS blast radius but requires broader IAM context; `gh-oidc-trust-fixtures`/`zarvyn-trustcheck` are experimental/small | Opportunity for focused, deterministic offline conformance oracle |

## Competitor/Adjacent Landscape

| Tool | Strength | Gap for this problem |
|------|----------|----------------------|
| zizmor | Excellent workflow static analysis, SARIF, autofixes | Not focused on cloud trust-policy document conformance/correlation |
| actionlint | Fast workflow linting/syntax | No OIDC trust-policy security model |
| ActionScope | AWS blast-radius correlation concept | Early-stage; broader scope; live-AWS path adds complexity |
| Checkov/Trivy/Kyverno | Policy/IaC scanning ecosystems | Generic; no dedicated GitHub OIDC trust-policy oracle with workflow-claim alignment |

## Pain Points

1. **Wildcard trust subjects** — `repo:org/repo:*` or `*` allows unintended workflow identities.
2. **Missing audience/claim constraints** — roles accept tokens not scoped to expected audience/provider.
3. **Pull request exposure** — PR subjects/environments can be attacker-influenced depending on workflow design.
4. **Unpinned login actions** — mutable OIDC login action tags create supply-chain risk before token exchange.
5. **Policy drift** — workflow changed but trust policy not updated, or stale trust policies remain deployable.
6. **No deterministic CI gate** — teams lack a simple SARIF-producing offline check for OIDC trust conformance.

## Product Decision

Build **baysoz-oidclattice**: an offline CLI/library that scans `.github/workflows` and trust-policy artifacts (AWS IAM trust JSON, Azure federated credential JSON, GCP workload identity provider config) and emits deterministic findings and SARIF.

## Why This Is Non-Trivial

- Parses two different domains (workflow claims and cloud trust policies).
- Normalizes provider-specific condition shapes.
- Performs alignment checks, not just pattern linting.
- Produces CI-grade SARIF with stable rule IDs and severities.
- Handles malformed inputs adversarially without crashing.

## Target Users

- Platform/DevSecOps teams hardening GitHub Actions OIDC.
- Security reviewers auditing cloud federation trust policies.
- CI pipelines needing deterministic SARIF gates before merge.

## Success Criteria

- Detects critical overbroad/wildcard trust policies.
- Flags unpinned OIDC login actions and missing `id-token` permissions.
- Produces SARIF 2.1.0 and machine-readable JSON.
- Runs offline with zero heavy services and minimal dependencies.
