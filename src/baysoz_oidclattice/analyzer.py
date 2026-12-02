"""Analysis engine for baysoz-oidclattice.

Built by Baysöz Labs <baysozlabs@proton.me>.
"""

from __future__ import annotations

from pathlib import Path

from .models import Finding, TrustPolicy, WorkflowClaim
from .rules import RULES
from .trust import parse_trust_policies
from .workflows import parse_workflows


def analyze_path(root: Path) -> list[Finding]:
    root = root.resolve()
    claims = parse_workflows(root)
    policies = parse_trust_policies(root)
    findings: list[Finding] = []
    findings.extend(_analyze_policies(policies))
    findings.extend(_analyze_workflows(claims, policies))
    findings.extend(_analyze_alignment(claims, policies))
    return _dedupe(findings)


def _finding(rule_id: str, file: str, message: str, **kwargs) -> Finding:
    rule = RULES[rule_id]
    return Finding(
        rule_id=rule_id,
        severity=rule.severity,
        message=message,
        file=file,
        remediation=rule.remediation,
        **kwargs,
    )


def _analyze_policies(policies: list[TrustPolicy]) -> list[Finding]:
    findings: list[Finding] = []
    for pol in policies:
        if not pol.subjects:
            findings.append(
                _finding(
                    "OL002",
                    pol.file,
                    f"{pol.provider.upper()} trust policy '{pol.name}' has no subject constraint.",
                    evidence={"policy": pol.name},
                )
            )
            continue
        for subj in pol.subjects:
            s = subj.strip()
            if "*" == s or s.endswith(":*") and "repo:" in s and s.count(":") <= 2:
                findings.append(
                    _finding(
                        "OL001",
                        pol.file,
                        f"Trust policy '{pol.name}' allows wildcard subject '{s}'.",
                        evidence={"subject": s, "policy": pol.name},
                    )
                )
            elif (
                "repo:" in s
                and ":ref:" not in s
                and ":environment:" not in s
                and ":pull_request" not in s
                and s.endswith(":*")
            ):
                findings.append(
                    _finding(
                        "OL003",
                        pol.file,
                        f"Trust policy '{pol.name}' allows broad repository subject '{s}'.",
                        evidence={"subject": s, "policy": pol.name},
                    )
                )
            if "pull_request" in s:
                findings.append(
                    _finding(
                        "OL009",
                        pol.file,
                        f"Trust policy '{pol.name}' allows pull_request subject '{s}'.",
                        evidence={"subject": s, "policy": pol.name},
                    )
                )
        if pol.provider == "aws" and not pol.audiences:
            findings.append(
                _finding(
                    "OL004",
                    pol.file,
                    f"AWS trust policy '{pol.name}' does not constrain the OIDC audience claim.",
                    evidence={"policy": pol.name},
                )
            )
        # wildcard operators
        cond = pol.conditions
        cond_text = str(cond)
        if "StringLike" in cond_text or "ForAnyValue:StringLike" in cond_text:
            findings.append(
                _finding(
                    "OL008",
                    pol.file,
                    f"Trust policy '{pol.name}' uses wildcard string matching in conditions.",
                    evidence={"policy": pol.name},
                )
            )
    return findings


def _analyze_workflows(claims: list[WorkflowClaim], policies: list[TrustPolicy]) -> list[Finding]:
    findings: list[Finding] = []
    for claim in claims:
        for action in claim.evidence.get("actions", []):
            if not action.get("pinned", False):
                findings.append(
                    _finding(
                        "OL007",
                        claim.workflow_file,
                        f"Job '{claim.job}' uses unpinned OIDC action '{action.get('uses')}'.",
                        evidence={"job": claim.job, "uses": action.get("uses")},
                    )
                )
        if claim.evidence.get("actions") and not _has_id_token_write(claim.permissions):
            findings.append(
                _finding(
                    "OL006",
                    claim.workflow_file,
                    (
                        f"Job '{claim.job}' uses OIDC login action but permissions "
                        "do not include id-token: write."
                    ),
                    evidence={"job": claim.job, "permissions": claim.permissions},
                )
            )
        if claim.uses_oidc and not any(_policy_matches_claim(pol, claim) for pol in policies):
            # Only flag if policies exist or the job is clearly OIDC-oriented.
            if policies or claim.evidence.get("actions"):
                findings.append(
                    _finding(
                        "OL005",
                        claim.workflow_file,
                        (
                            f"Job '{claim.job}' requests/uses OIDC but no scanned trust "
                            "policy matches its claims."
                        ),
                        evidence={
                            "job": claim.job,
                            "subjects": claim.subjects,
                            "provider": claim.provider,
                        },
                    )
                )
    return findings


def _analyze_alignment(claims: list[WorkflowClaim], policies: list[TrustPolicy]) -> list[Finding]:
    findings: list[Finding] = []
    all_claim_subjects = {s for c in claims for s in c.subjects}
    all_claim_envs = {e for c in claims for e in c.environments}
    all_claim_refs = set()
    for c in claims:
        all_claim_refs.update(c.refs)
    for pol in policies:
        for subj in pol.subjects:
            if ":environment:" in subj:
                env = subj.split(":environment:", 1)[1]
                if env and all_claim_envs and env not in all_claim_envs:
                    findings.append(
                        _finding(
                            "OL010",
                            pol.file,
                            (
                                f"Trust policy '{pol.name}' requires environment '{env}' "
                                "not declared by scanned workflows."
                            ),
                            evidence={"policy": pol.name, "environment": env},
                        )
                    )
            if ":ref:refs/heads/" in subj:
                branch = subj.split(":ref:refs/heads/", 1)[1]
                expected = f"refs/heads/{branch}"
                has_branch_refs = any(r.startswith("refs/heads/") for r in all_claim_refs)
                if (
                    branch
                    and all_claim_refs
                    and expected not in all_claim_refs
                    and not has_branch_refs
                ):
                    findings.append(
                        _finding(
                            "OL010",
                            pol.file,
                            (
                                f"Trust policy '{pol.name}' requires ref '{expected}' "
                                "not observed in scanned workflows."
                            ),
                            evidence={"policy": pol.name, "ref": expected},
                        )
                    )
            # if policy subject is very specific but no workflow claims at all, warn
            if "repo:" in subj and all_claim_subjects and "*" not in subj:
                matches = any(_subject_compatible(subj, cs) for cs in all_claim_subjects)
                # avoid noisy duplicate with env/ref checks
                if not matches and ":environment:" not in subj and ":ref:" not in subj:
                    findings.append(
                        _finding(
                            "OL010",
                            pol.file,
                            (
                                f"Trust policy '{pol.name}' subject '{subj}' is not "
                                "represented by scanned workflow claims."
                            ),
                            evidence={"policy": pol.name, "subject": subj},
                        )
                    )
    return findings


def _has_id_token_write(perms: dict) -> bool:
    if perms.get("_level") == "write-all":
        return True
    val = perms.get("id-token") or perms.get("id_token")
    return str(val).lower() == "write"


def _policy_matches_claim(policy: TrustPolicy, claim: WorkflowClaim) -> bool:
    if (
        policy.provider != claim.provider
        and claim.provider != "unknown"
        and policy.provider != "aws"
    ):
        # AWS provider is default for unknown; be permissive only where sensible.
        if not (policy.provider == "aws" and claim.provider == "unknown"):
            return False
    if not policy.subjects:
        return False
    for subj in policy.subjects:
        for csub in claim.subjects or [f"repo:*:{claim.job}"]:
            if _subject_compatible(subj, csub):
                return True
        # attributeCondition contains repo name
        if "assertion.repository" in subj and claim.subjects:
            repo = claim.subjects[0].split(":")[1] if ":" in claim.subjects[0] else ""
            if repo and repo in subj:
                return True
    return False


def _subject_compatible(policy_subj: str, claim_subj: str) -> bool:
    p = policy_subj.strip()
    c = claim_subj.strip()
    if p == "*":
        return True
    if p == c:
        return True
    if p.endswith("*"):
        return c.startswith(p[:-1])
    # repo:owner/repo:* should match repo:owner/repo:ref:...
    if p.endswith(":*") and c.startswith(p[:-1]):
        return True
    # broad claim should not match narrow policy unless wildcard
    if c.endswith(":*") and p.startswith(c[:-1]):
        return True
    return False


def _dedupe(findings: list[Finding]) -> list[Finding]:
    seen: set[tuple] = set()
    out: list[Finding] = []
    for f in findings:
        key = (f.rule_id, f.file, f.line, f.message)
        if key in seen:
            continue
        seen.add(key)
        out.append(f)
    out.sort(key=lambda x: (-x.severity.rank, x.file, x.line, x.rule_id))
    return out
