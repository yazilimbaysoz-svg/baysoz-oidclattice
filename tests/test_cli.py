"""CLI tests for baysoz-oidclattice by Baysöz Labs <baysozlabs@proton.me>."""

from __future__ import annotations

import json
from pathlib import Path

from baysoz_oidclattice.cli import main


def test_version(capsys):
    try:
        main(["--version"])
    except SystemExit as e:
        assert e.code == 0
    out = capsys.readouterr().out
    assert "baysoz-oidclattice" in out
    assert "Baysöz Labs" in out
    assert "baysozlabs@proton.me" in out


def test_rules_json(capsys):
    rc = main(["rules", "--format", "json"])
    assert rc == 0
    data = json.loads(capsys.readouterr().out)
    assert data["tool"] == "baysoz-oidclattice"
    assert any(r["id"] == "OL001" for r in data["rules"])


def test_scan_clean_exit_zero(tmp_path: Path, capsys):
    (tmp_path / ".github" / "workflows").mkdir(parents=True)
    (tmp_path / ".github" / "workflows" / "ci.yml").write_text(
        "name: CI\non: push\njobs:\n"
        "  t:\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo ok\n",
        encoding="utf-8",
    )
    rc = main(["scan", str(tmp_path), "--no-fail"])
    assert rc == 0
    assert "baysoz-oidclattice" in capsys.readouterr().out


def test_scan_fail_on_finding(ws, capsys):
    from tests.conftest import write_workflow

    write_workflow(
        ws,
        "deploy.yml",
        """
name: Deploy
on: push
permissions:
  id-token: write
  contents: read
jobs:
  deploy:
    runs-on: ubuntu-latest
    steps:
      - uses: aws-actions/configure-aws-credentials@v4
        with:
          role-to-assume: arn:aws:iam::123456789012:role/test
""",
    )
    rc = main(["scan", str(ws), "--fail-on", "high"])
    assert rc == 1
    out = capsys.readouterr().out
    assert "OL007" in out
