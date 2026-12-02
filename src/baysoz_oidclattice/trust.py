"""Trust policy parsing for baysoz-oidclattice.

Built by Baysöz Labs <baysozlabs@proton.me>.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import yaml

from .models import TrustPolicy


def _load_structured(path: Path) -> Any:
    text = path.read_text(encoding="utf-8")
    if path.suffix.lower() == ".json":
        return json.loads(text)
    return yaml.safe_load(text)


def _iter_policy_files(root: Path) -> list[Path]:
    candidates: list[Path] = []
    for ext in ("*.json", "*.yml", "*.yaml"):
        candidates.extend(root.rglob(ext))
    # Skip common noisy dirs
    skip = {".git", ".venv", "node_modules", "dist", "build", "__pycache__"}
    out = []
    for p in candidates:
        if any(part in skip for part in p.parts):
            continue
        if ".github/workflows" in str(p).replace("\\", "/"):
            continue
        out.append(p)
    return sorted(set(out))


def parse_trust_policies(root: Path) -> list[TrustPolicy]:
    policies: list[TrustPolicy] = []
    for path in _iter_policy_files(root):
        try:
            data = _load_structured(path)
        except Exception:  # noqa: S112 - malformed user input should not abort scan
            continue
        policies.extend(_extract_policies(path, root, data))
    return policies


def _extract_policies(path: Path, root: Path, data: Any) -> list[TrustPolicy]:
    found: list[TrustPolicy] = []
    rel = str(path.relative_to(root))
    if isinstance(data, dict):
        # AWS IAM role trust policy
        arp = data.get("AssumeRolePolicyDocument")
        if isinstance(arp, dict):
            found.append(_aws_policy(rel, data.get("RoleName", path.stem), arp))
        if "Statement" in data and _looks_like_aws_trust(data):
            found.append(_aws_policy(rel, data.get("RoleName", path.stem), data))
        # GCP Workload Identity Provider / pool provider config
        if _looks_like_gcp(data):
            found.append(_gcp_policy(rel, data))
        # Azure federated credential
        if _looks_like_azure(data):
            found.append(_azure_policy(rel, data))
        # Terraform-ish JSON/YAML wrappers: look for nested dicts
        for key in ("resource", "module", "resources"):
            if key in data:
                found.extend(_extract_nested(rel, data[key]))
    elif isinstance(data, list):
        for item in data:
            found.extend(_extract_policies(path, root, item))
    return found


def _extract_nested(rel: str, obj: Any) -> list[TrustPolicy]:
    out: list[TrustPolicy] = []
    if isinstance(obj, dict):
        # aws_iam_role style: {"aws_iam_role": {"name": {"assume_role_policy": ...}}}
        for k, v in obj.items():
            if k == "aws_iam_role" and isinstance(v, dict):
                for role_name, role_cfg in v.items():
                    if isinstance(role_cfg, dict):
                        arp = role_cfg.get("assume_role_policy")
                        if isinstance(arp, str):
                            try:
                                arp = json.loads(arp)
                            except Exception:
                                arp = None
                        if isinstance(arp, dict):
                            out.append(_aws_policy(rel, str(role_name), arp))
            else:
                out.extend(_extract_nested(rel, v))
    elif isinstance(obj, list):
        for item in obj:
            out.extend(_extract_nested(rel, item))
    return out


def _looks_like_aws_trust(doc: dict[str, Any]) -> bool:
    stmts = doc.get("Statement")
    if not isinstance(stmts, list):
        return False
    for stmt in stmts:
        if not isinstance(stmt, dict):
            continue
        principal = stmt.get("Principal", {})
        action = stmt.get("Action")
        actions = action if isinstance(action, list) else [action]
        if "sts:AssumeRoleWithWebIdentity" in actions:
            return True
        if isinstance(principal, dict):
            fed = principal.get("Federated")
            gh_oidc = "token.actions.githubusercontent.com"
            if isinstance(fed, str) and (gh_oidc in fed or "oidc-provider" in fed):
                return True
            if isinstance(fed, list) and any(gh_oidc in str(x) for x in fed):
                return True
    return False


def _aws_policy(rel: str, name: str, doc: dict[str, Any]) -> TrustPolicy:
    subjects: list[str] = []
    audiences: list[str] = []
    conditions: dict[str, Any] = {}
    stmts = doc.get("Statement", [])
    stmts = stmts if isinstance(stmts, list) else [stmts]
    for stmt in stmts:
        if not isinstance(stmt, dict):
            continue
        cond = stmt.get("Condition", {})
        if isinstance(cond, dict):
            conditions.update(cond)
            for _op, clause in cond.items():
                if not isinstance(clause, dict):
                    continue
                for k, v in clause.items():
                    key = str(k).lower()
                    vals = v if isinstance(v, list) else [v]
                    vals = [str(x) for x in vals]
                    if key.endswith(":sub") or key == "sub":
                        subjects.extend(vals)
                    if key.endswith(":aud") or key == "aud":
                        audiences.extend(vals)
    return TrustPolicy(
        file=rel,
        provider="aws",
        name=str(name),
        subjects=sorted(set(subjects)),
        audiences=sorted(set(audiences)),
        conditions=conditions,
        raw=doc,
    )


def _looks_like_gcp(data: dict[str, Any]) -> bool:
    # Workload identity provider attributeCondition or GitHub issuer hints
    if "attributeCondition" in data or "attributeMapping" in data:
        issuer = str(data.get("issuerUri", "") or data.get("issuer", ""))
        cond = str(data.get("attributeCondition", ""))
        if "token.actions.githubusercontent.com" in issuer or "assertion.repository" in cond:
            return True
    if str(data.get("issuer", "")).startswith("https://token.actions.githubusercontent.com"):
        return True
    return False


def _gcp_policy(rel: str, data: dict[str, Any]) -> TrustPolicy:
    subjects: list[str] = []
    audiences: list[str] = []
    cond = str(data.get("attributeCondition", ""))
    if cond:
        subjects.append(cond)
    aud = data.get("audience")
    if isinstance(aud, str):
        audiences.append(aud)
    elif isinstance(aud, list):
        audiences.extend(str(x) for x in aud)
    return TrustPolicy(
        file=rel,
        provider="gcp",
        name=str(data.get("name", data.get("displayName", Path(rel).stem))),
        subjects=subjects,
        audiences=sorted(set(audiences)),
        conditions={"attributeCondition": cond} if cond else {},
        raw=data,
    )


def _looks_like_azure(data: dict[str, Any]) -> bool:
    issuer = str(data.get("issuer", ""))
    subject = str(data.get("subject", ""))
    return "token.actions.githubusercontent.com" in issuer and ("repo:" in subject or subject != "")


def _azure_policy(rel: str, data: dict[str, Any]) -> TrustPolicy:
    subject = str(data.get("subject", "")).strip()
    audiences = data.get("audiences")
    auds = [str(x) for x in audiences] if isinstance(audiences, list) else []
    return TrustPolicy(
        file=rel,
        provider="azure",
        name=str(data.get("name", Path(rel).stem)),
        subjects=[subject] if subject else [],
        audiences=sorted(set(auds)),
        conditions={"issuer": data.get("issuer", ""), "subject": subject},
        raw=data,
    )
