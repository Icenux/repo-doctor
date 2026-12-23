"""Checks on the default branch and the severity of an incomplete scan (#174)."""

from __future__ import annotations

from pathlib import Path

from repo_doctor.checks.base import INCOMPLETE_ID
from repo_doctor.checks.ci_security import load_workflows
from repo_doctor.models import Category, Finding, RepoResult, Severity
from repo_doctor.tui.widgets.triage import security_incomplete
from tests.factory import RepoBuilder
from tests.helpers import ctx, run

RISKY = """\
name: ci
on: pull_request_target
jobs:
  t:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          ref: ${{ github.event.pull_request.head.sha }}
      - run: make test
"""
SAFE = """\
name: ci
on: [push]
permissions:
  contents: read
jobs:
  t:
    runs-on: ubuntu-latest
    steps:
      - run: make test
"""


def _repo(tmp_path: Path) -> RepoBuilder:
    rb = RepoBuilder.create(tmp_path / "r")
    rb.write(".github/workflows/ci.yml", RISKY).commit("risky on main")
    rb.branch("fix").checkout("fix")
    rb.write(".github/workflows/ci.yml", SAFE).commit("fix")
    return rb


def test_default_branch_workflows_are_checked(tmp_path: Path) -> None:
    rb = _repo(tmp_path)
    found = run("ci-security", rb.path)
    assert found, "a risk on the default branch must be reported from another branch too"
    assert all(f.message.startswith("on the default branch main: ") for f in found)
    assert all(f.data["branch"] == "main" and not f.fixable for f in found)
    assert all(f.key.startswith("main:") for f in found)


def test_same_workflow_on_both_branches_is_not_duplicated(tmp_path: Path) -> None:
    rb = RepoBuilder.create(tmp_path / "r")
    rb.write(".github/workflows/ci.yml", RISKY).commit()
    rb.branch("feat").checkout("feat")
    rb.write("x.txt", "1").commit()
    found = run("ci-security", rb.path)
    assert found and not any("branch" in f.data for f in found)


def test_on_default_branch_nothing_extra(tmp_path: Path) -> None:
    rb = _repo(tmp_path)
    rb.checkout("main")
    found = run("ci-security", rb.path)
    assert found and not any("branch" in f.data for f in found)
    assert ctx(rb.path).default_branch_view is None


def test_remote_default_branch_has_priority(tmp_path: Path) -> None:
    rb = _repo(tmp_path)
    main = rb.git("rev-parse", "main").strip()
    rb.git("update-ref", "refs/remotes/origin/main", main)
    rb.remote("origin", "https://git.example.ts.net/someone/proj.git")
    rb.git("symbolic-ref", "refs/remotes/origin/HEAD", "refs/remotes/origin/main")
    rb.git("branch", "-f", "main", "fix")  # local main is already fixed, the remote one is not
    c = ctx(rb.path)
    assert c.default_branch_view == ("refs/remotes/origin/main", "main")
    assert [w.path for w in load_workflows(c, "refs/remotes/origin/main")] == [
        ".github/workflows/ci.yml"
    ]


def test_ci_fix_ignores_default_branch_findings(tmp_path: Path) -> None:
    from repo_doctor.checks import get_check

    rb = _repo(tmp_path)
    check = get_check("ci-security")
    assert check is not None
    c = ctx(rb.path)
    found = check.run(c)
    assert check.fix(c, found) is None


def test_read_ref_text_limits(tmp_path: Path) -> None:
    rb = RepoBuilder.create(tmp_path / "r")
    rb.write("a.txt", "x" * 3000).write("b.bin", b"\0\1").commit()
    c = ctx(rb.path)
    assert c.read_ref_text("HEAD", "a.txt") == "x" * 3000
    assert c.read_ref_text("HEAD", "a.txt", limit_kb=1) is None
    assert c.read_ref_text("HEAD", "b.bin") is None
    assert c.read_ref_text("HEAD", "missing.txt") is None


# ------------------------------------------------------------------ scan-incomplete
def test_security_incomplete_is_medium(tmp_path: Path) -> None:
    from repo_doctor.config import Config, LimitsConfig

    rb = RepoBuilder.create(tmp_path / "r")
    rb.write("big.txt", "x" * 3000).commit()
    (f,) = run("secrets-tree", rb.path, Config(limits=LimitsConfig(max_file_kb=1)))
    assert f.check_id == INCOMPLETE_ID
    assert f.severity is Severity.MEDIUM and f.category is Category.SECURITY


def test_maintenance_incomplete_stays_low() -> None:
    from repo_doctor.checks import get_check

    check = get_check("large-files")
    assert check is not None
    f = check.incomplete("x")
    assert f.severity is Severity.LOW and f.category is Category.MAINTENANCE
    py = get_check("python-risks")
    assert py is not None
    capped = py.incomplete("x", severity=Severity.LOW)
    assert capped.severity is Severity.LOW and capped.category is Category.SECURITY


def _repo_result(*findings: Finding) -> RepoResult:
    return RepoResult(path="/x/r", name="r", root="~/projects", findings=list(findings))


def test_triage_marker() -> None:
    from repo_doctor.checks import get_check

    sec, py = get_check("secrets-tree"), get_check("python-risks")
    assert sec is not None and py is not None
    assert security_incomplete(_repo_result(sec.incomplete("timeout")))
    assert not security_incomplete(_repo_result(py.incomplete("cap", severity=Severity.LOW)))
    assert not security_incomplete(_repo_result())


def test_triage_row_shows_incomplete_note() -> None:
    from repo_doctor.checks import get_check
    from repo_doctor.tui.theme import PALETTE as palette
    from repo_doctor.tui.widgets.triage import Columns, repo_row

    sec = get_check("secrets-tree")
    assert sec is not None
    repo = _repo_result(sec.incomplete("timeout"))
    wide = repo_row(repo, Columns(width=140, show_activity=False, show_host=False), palette)
    assert "r incomplete scan" in " ".join(wide.plain.split())
    narrow = repo_row(repo, Columns(width=40, show_activity=False, show_host=False), palette)
    assert "incomplete scan" not in narrow.plain  # on a narrow terminal the name takes precedence
    assert (
        wide.cell_len
        == repo_row(
            _repo_result(), Columns(width=140, show_activity=False, show_host=False), palette
        ).cell_len
    )
