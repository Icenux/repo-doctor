"""Findings with gitleaks and with the built-in scanner match (#213)."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from repo_doctor import secrets_scan
from repo_doctor.models import FileChange, ignore_covers
from repo_doctor.secrets_scan import gitleaks_kind, gitleaks_rule
from tests import factory as fx
from tests.factory import RepoBuilder
from tests.helpers import run


@pytest.mark.parametrize(
    ("rule", "own"),
    [
        ("github-pat", "github-token"),  # classic ghp_…, not github_pat_…
        ("github-fine-grained-pat", "github-pat"),
        ("github-oauth", "github-token"),
        ("aws-access-token", "aws-access-key"),
        ("gitlab-ptt", "gitlab-token"),
        ("slack-webhook-url", "slack-webhook"),
        ("generic-api-key", "generic-secret"),
        ("something-new", None),
        ("github-something", None),  # the family is not guessed from the prefix
    ],
)
def test_gitleaks_rule_table(rule: str, own: str | None) -> None:
    assert gitleaks_rule(rule) == own


def test_classic_token_is_not_called_fine_grained() -> None:
    assert gitleaks_kind("github-pat") == "GitHub token"
    assert gitleaks_kind("github-fine-grained-pat") == "GitHub fine-grained token"


def _fake_gitleaks(monkeypatch: pytest.MonkeyPatch, report: list[dict[str, Any]]) -> None:
    monkeypatch.setattr(secrets_scan, "gitleaks_available", lambda: True)
    monkeypatch.setattr("repo_doctor.checks.secrets.gitleaks_available", lambda: True)

    def fake_run(cmd: list[str], limit: float, env: dict[str, str] | None = None) -> None:
        Path(cmd[cmd.index("--report-path") + 1]).write_text(json.dumps(report))

    monkeypatch.setattr(secrets_scan, "_exec", fake_run)


def _shape(findings: list[Any]) -> set[tuple[Any, ...]]:
    return {(f.kind, f.location.path, f.location.line, f.snippet) for f in findings}


def test_both_scanners_find_the_same(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    token, db = fx.fake_github_token(), fx.fake_db_url()
    rb = RepoBuilder.create(tmp_path / "r")
    rb.write(".env", f"GITHUB_TOKEN={token}\nDATABASE_URL={db}\n").commit()
    builtin = run("secrets-tree", rb.path)
    assert {f.kind for f in builtin} == {"GitHub token", "Connection string with a password"}
    # the default gitleaks rules do not look for a password in a connection string
    leak = {
        "RuleID": "github-pat",
        "File": str(rb.path) + "/.env",
        "StartLine": 1,
        "Secret": token,
    }
    _fake_gitleaks(monkeypatch, [leak])
    with_gitleaks = run("secrets-tree", rb.path)
    assert _shape(with_gitleaks) == _shape(builtin)


@pytest.mark.parametrize(
    ("have", "new", "covered"),
    [
        (".env", "/.env", True),
        (".env", "/config/.env", True),
        (".env.*", "/.env.production", True),
        ("node_modules", "node_modules/", True),
        ("node_modules/", "/node_modules/", True),
        ("node_modules/", "node_modules", False),  # directories only ≠ files too
        ("/.env", ".env", False),  # the root does not cover subdirectories
        ("config/.env", "/.env", False),
        ("!.env", "/.env", False),
        ("[ab].env", "/a.env", False),  # we do not judge more complex patterns
    ],
)
def test_ignore_covers(have: str, new: str, covered: bool) -> None:
    assert ignore_covers(have, new) is covered


def test_append_skips_covered_ignore_pattern() -> None:
    change = FileChange(path=".gitignore", action="append", content="/.env\n", header="# x")
    assert change.result(".env\n") == ".env\n"
    other = FileChange(path="notes.txt", action="append", content="/.env\n")
    assert other.result(".env\n") == ".env\n\n/.env\n"  # ignore files only
