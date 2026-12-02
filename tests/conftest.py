"""Test fixtures for baysoz-oidclattice by Baysöz Labs <baysozlabs@proton.me>."""

from __future__ import annotations

import json
from pathlib import Path

import pytest


@pytest.fixture()
def ws(tmp_path: Path) -> Path:
    (tmp_path / ".github" / "workflows").mkdir(parents=True)
    (tmp_path / "infra").mkdir()
    # minimal git config for repo inference
    gitcfg = tmp_path / ".git"
    gitcfg.mkdir()
    (gitcfg / "config").write_text(
        '[remote "origin"]\n\turl = https://github.com/acme/example.git\n',
        encoding="utf-8",
    )
    return tmp_path


def write_workflow(ws: Path, name: str, content: str) -> Path:
    p = ws / ".github" / "workflows" / name
    p.write_text(content, encoding="utf-8")
    return p


def write_policy(ws: Path, name: str, obj: dict) -> Path:
    p = ws / "infra" / name
    p.write_text(json.dumps(obj, indent=2), encoding="utf-8")
    return p
