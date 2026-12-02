# Security Policy — baysoz-oidclattice

**Maintainer:** Baysöz Labs <baysozlabs@proton.me>

## Supported Versions

| Version | Supported |
|---------|-----------|
| 0.1.x   | Yes |

## Reporting a Vulnerability

Report security issues privately to **Baysöz Labs <baysozlabs@proton.me>**. Include:

- affected version and command
- reproduction steps or sample input
- expected vs actual behavior
- impact assessment

Do not open public issues for unpatched vulnerabilities.

## Security Design

- **Offline-first:** parsing and analysis run locally; no network calls, no telemetry.
- **No code execution:** YAML/JSON inputs are parsed as data; the tool does not evaluate templates or shell.
- **Defensive parsing:** malformed files are skipped rather than crashing the scan.
- **Deterministic output:** same inputs produce same findings and SARIF structure.
- **Least privilege:** CI workflow should run with read-only repository permissions.

## Supply Chain

- Dependencies are minimal (`PyYAML`).
- Release builds should be pinned and reviewed.
- CI enforces Ruff and Semgrep gates before release.
