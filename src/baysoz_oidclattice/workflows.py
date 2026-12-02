"""GitHub Actions workflow parsing for baysoz-oidclattice.

Built by Baysöz Labs <baysozlabs@proton.me>.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

import yaml

from .models import WorkflowClaim

OIDC_ACTION_HINTS = {
    "aws-actions/configure-aws-credentials": "aws",
    "google-github-actions/auth": "gcp",
    "azure/login": "azure",
}
SHA40 = 40


def _safe_load_yaml(path: Path) -> dict[str, Any] | None:
    try:
        data = yaml.safe_load(path.read_text(encoding="utf-8"))
    except Exception:
        return None
    return data if isinstance(data, dict) else None


def _as_dict(value: Any) -> dict[str, Any]:
    return value if isinstance(value, dict) else {}


def _as_list(value: Any) -> list[Any]:
    return value if isinstance(value, list) else []


def _normalize_permissions(value: Any) -> dict[str, Any]:
    if isinstance(value, str):
        return {"_level": value}
    if isinstance(value, dict):
        return {str(k): v for k, v in value.items()}
    return {}


def _has_id_token_write(perms: dict[str, Any]) -> bool:
    if perms.get("_level") in {"write-all", "read-all"}:
        return perms.get("_level") == "write-all"
    val = perms.get("id-token") or perms.get("id_token")
    return str(val).lower() == "write"


def _action_ref_is_pinned(uses: str) -> bool:
    if "@" not in uses:
        return False
    ref = uses.rsplit("@", 1)[1].strip()
    if len(ref) != SHA40:
        return False
    return all(c in "0123456789abcdef" for c in ref.lower())


def detect_provider(uses: str) -> str | None:
    lower = uses.lower()
    for hint, provider in OIDC_ACTION_HINTS.items():
        if lower.startswith(hint + "@") or lower == hint:
            return provider
    return None


def parse_workflows(root: Path) -> list[WorkflowClaim]:
    wf_dir = root / ".github" / "workflows"
    claims: list[WorkflowClaim] = []
    if not wf_dir.is_dir():
        return claims
    for path in sorted(wf_dir.glob("*.y*ml")):
        data = _safe_load_yaml(path)
        if data is None:
            continue
        wf_perms = _normalize_permissions(data.get("permissions"))
        jobs = _as_dict(data.get("jobs"))
        for job_name, job_data_any in jobs.items():
            job_data = _as_dict(job_data_any)
            job_perms = _normalize_permissions(job_data.get("permissions")) or wf_perms
            uses_oidc = _has_id_token_write(job_perms)
            providers: set[str] = set()
            action_refs: list[dict[str, Any]] = []
            for step in _as_list(job_data.get("steps")):
                step_dict = _as_dict(step)
                uses = str(step_dict.get("uses", "")).strip()
                if not uses:
                    continue
                provider = detect_provider(uses)
                if provider:
                    providers.add(provider)
                    uses_oidc = True
                    action_refs.append(
                        {
                            "uses": uses,
                            "provider": provider,
                            "pinned": _action_ref_is_pinned(uses),
                        }
                    )
            if not uses_oidc and not action_refs:
                continue
            envs: list[str] = []
            env = job_data.get("environment")
            if isinstance(env, str):
                envs.append(env)
            elif isinstance(env, dict) and "name" in env:
                envs.append(str(env["name"]))
            refs = _collect_refs(data)
            subjects = _infer_subjects(root, refs, envs)
            provider = next(iter(sorted(providers))) if providers else "unknown"
            claims.append(
                WorkflowClaim(
                    workflow_file=str(path.relative_to(root)),
                    job=str(job_name),
                    uses_oidc=uses_oidc,
                    provider=provider,
                    subjects=subjects,
                    audiences=[],
                    environments=envs,
                    refs=refs,
                    job_workflow_refs=[],
                    permissions=job_perms,
                    evidence={"actions": action_refs, "workflow": path.name},
                )
            )
    return claims


def _collect_refs(workflow: dict[str, Any]) -> list[str]:
    refs: set[str] = set()
    on = workflow.get("on") or workflow.get(True)
    if isinstance(on, str):
        refs.add(on)
    elif isinstance(on, list):
        refs.update(str(x) for x in on)
    elif isinstance(on, dict):
        for event, cfg in on.items():
            if event == "push":
                branches = _as_dict(cfg).get("branches")
                for b in _as_list(branches):
                    refs.add(f"refs/heads/{b}")
            elif event == "workflow_dispatch":
                refs.add("workflow_dispatch")
            elif event == "release":
                refs.add("release")
            elif event == "pull_request":
                refs.add("pull_request")
            else:
                refs.add(str(event))
    return sorted(refs)


def _infer_subjects(root: Path, refs: list[str], environments: list[str]) -> list[str]:
    repo = _guess_repo(root)
    subjects: list[str] = []
    if repo:
        subjects.append(f"repo:{repo}:*")
        for ref in refs:
            if ref.startswith("refs/heads/"):
                branch = ref.removeprefix("refs/heads/")
                subjects.append(f"repo:{repo}:ref:refs/heads/{branch}")
            elif ref == "pull_request":
                subjects.append(f"repo:{repo}:pull_request")
        for env in environments:
            subjects.append(f"repo:{repo}:environment:{env}")
    return sorted(set(subjects))


def _guess_repo(root: Path) -> str | None:
    git_config = root / ".git" / "config"
    if not git_config.exists():
        return None
    try:
        text = git_config.read_text(encoding="utf-8", errors="ignore")
    except Exception:
        return None
    # Simple remote origin parser; avoids subprocess.
    marker = "github.com"
    for line in text.splitlines():
        line = line.strip()
        if marker not in line or "url" not in line:
            continue
        # handles git@github.com:owner/repo.git and https://github.com/owner/repo.git
        if ":" in line and "git@" in line:
            part = line.split(":", 1)[1]
        else:
            part = line.split(marker, 1)[1].lstrip("/:")
        part = part.removesuffix(".git")
        if "/" in part:
            owner, repo = part.split("/", 1)
            repo = repo.split("/")[0]
            if owner and repo:
                return f"{owner}/{repo}"
    return None
