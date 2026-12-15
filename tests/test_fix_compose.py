"""Opravy, které sahají na stejný soubor, se v jedné léčbě skládají (#192)."""

from __future__ import annotations

from datetime import date
from pathlib import Path

import pytest

from repo_doctor.fixes import apply, plan, unchanged_note
from repo_doctor.gitwrap import Git
from repo_doctor.models import FileChange, Patch
from tests.factory import RepoBuilder, git
from tests.helpers import ctx
from tests.test_fixes import _findings

TODAY = date(2026, 9, 30)


def _repo_without_gitignore(tmp: Path) -> RepoBuilder:
    rb = RepoBuilder.create(tmp / "r")
    rb.write("main.py", "print(1)\n").write("pyproject.toml", "[project]\nname='m'\n")
    rb.write(".env", "SECRET=1\n").commit("init")
    return rb


@pytest.mark.parametrize("reverse", [False, True])
def test_env_committed_and_gitignore_missing_compose(tmp_path: Path, reverse: bool) -> None:
    rb = _repo_without_gitignore(tmp_path)
    patches = [
        p
        for p in plan(ctx(rb.path), _findings(rb.path))
        if p.check_id in {"env-committed", "gitignore-missing"}
    ]
    assert {p.check_id for p in patches} == {"env-committed", "gitignore-missing"}
    if reverse:
        patches.reverse()
    result = apply(Git(rb.path), patches, today=TODAY)
    assert {c for c, _sha in result.commits} == {"env-committed", "gitignore-missing"}
    assert result.unchanged == []
    ignore = git(rb.path, "show", f"{result.branch}:.gitignore")
    lines = {line.strip() for line in ignore.splitlines()}
    assert ".env" in lines and "__pycache__/" in lines  # obojí, v libovolném pořadí
    assert len([line for line in ignore.splitlines() if line.strip() == ".env"]) == 1


def test_precommit_and_prepush_compose(tmp_path: Path) -> None:
    rb = _repo_without_gitignore(tmp_path)
    rb.git("remote", "add", "origin", "https://git.example.ts.net/nekdo/proj.git")
    found = [f for f in _findings(rb.path) if f.check_id in {"precommit-missing", "prepush-guard"}]
    patches = [
        p
        for p in plan(ctx(rb.path), found)
        if p.check_id == "precommit-missing" or p.variant == "precommit"
    ]
    assert len(patches) == 2
    result = apply(Git(rb.path), patches, today=TODAY)
    assert len(result.commits) == 2
    cfg = git(rb.path, "show", f"{result.branch}:.pre-commit-config.yaml")
    assert cfg.count("repos:") == 1 and "gitleaks" in cfg
    from repo_doctor.checks.prepush import precommit_protects

    assert precommit_protects(cfg)  # blok hlídače se připojil k vygenerovanému souboru


def test_existing_file_is_not_merged(tmp_path: Path) -> None:
    # soubor, který už je v HEAD, `create` dál nepřepisuje ani nedoplňuje
    change = FileChange(path=".gitignore", action="create", content="a\nb\n")
    assert change.result("x\n") == "x\n"
    assert change.result("x\n", created_in_batch=True) == "x\n\na\nb\n"
    yml = FileChange(path="c.yaml", action="create", content="k: 1\n", extend="  - x\n")
    assert yml.result("repos:\n  - y\n", created_in_batch=True) == "repos:\n  - y\n"
    yml.extend_after_key = "repos"
    assert yml.result("repos:\n  - y\n", created_in_batch=True) == "repos:\n  - y\n  - x\n"
    assert yml.result("repos:\n  - y\nci: 1\n", created_in_batch=True) == "repos:\n  - y\nci: 1\n"


def test_fix_without_change_is_reported(tmp_path: Path) -> None:
    rb = RepoBuilder.create(tmp_path / "r")
    rb.write("a.txt", "x\n").write(".gitignore", ".env\n").commit()
    patches = [
        Patch(
            check_id="gitignore-incomplete",
            title="Doplnit .gitignore",
            summary="",
            changes=[FileChange(path=".gitignore", action="append", content=".env")],
        ),
        Patch(
            check_id="readme-missing",
            title="README",
            summary="",
            changes=[FileChange(path="README.md", action="create", content="# r\n")],
        ),
    ]
    result = apply(Git(rb.path), patches, today=TODAY)
    assert [c for c, _ in result.commits] == ["readme-missing"]
    assert result.unchanged == [("gitignore-incomplete", "Doplnit .gitignore")]
    note = unchanged_note(result)
    assert note is not None and "Doplnit .gitignore (gitignore-incomplete)" in note
