"""Small issues from a manual walk through the TUI (#199)."""

from __future__ import annotations

from pathlib import Path

from repo_doctor import publish
from repo_doctor.config import Config
from repo_doctor.fixes import would_commit
from repo_doctor.gitwrap import Git
from repo_doctor.models import Category, FileChange, Finding, Location, Patch, Severity
from repo_doctor.secrets_scan import gitleaks_kind
from repo_doctor.tui.screens.dashboard import DashboardScreen, TriageList
from repo_doctor.tui.screens.detail import diagnosis
from tests.factory import RepoBuilder
from tests.tui_helpers import make_app


def _patch(check_id: str, line: str) -> Patch:
    change = FileChange(path=".gitignore", action="append", content=line)
    return Patch(check_id=check_id, title=check_id, summary="", changes=[change])


def test_would_commit_skips_patch_that_changes_nothing() -> None:
    patches = [_patch("a", ".env\n"), _patch("b", ".env\n"), _patch("c", "*.log\n")]
    files = {".gitignore": "node_modules/\n"}
    assert would_commit(patches, files.get) == [True, False, True]
    assert would_commit([_patch("a", ".env\n")], {".gitignore": ".env\n"}.get) == [False]


def test_publish_status_counts_commits_beyond_default_without_remote(tmp_path: Path) -> None:
    rb = RepoBuilder.create(tmp_path / "r")
    for i in range(5):
        rb.write(f"f{i}.txt", f"{i}\n").commit(f"c{i}")
    rb.git("checkout", "-q", "-b", "repo-doctor/fixes-2026-10-27")
    rb.write(".gitignore", ".env\n").commit("chore(repo-doctor): gitignore-env")
    rb.git("checkout", "-q", "main")
    st = publish.local_status(Git(rb.path), Config())
    assert st.remote is None
    assert [c.subject for c in st.commits] == ["chore(repo-doctor): gitignore-env"]


def test_gitleaks_rules_get_translated_names() -> None:
    assert gitleaks_kind("private-key") == "Private key"
    assert gitleaks_kind("gcp-api-key") == "Google API key"
    assert gitleaks_kind("generic-api-key") == "Generic secret"
    assert gitleaks_kind("anthropic-api-key") == "Anthropic API key"
    assert gitleaks_kind("something-new") == "Secret (gitleaks rule something-new)"


async def test_diagnosis_aligns_long_data_keys(tmp_path: Path) -> None:
    app = make_app(tmp_path)
    async with app.run_test(size=(100, 31)) as pilot:
        await pilot.pause()
        f = Finding(
            check_id="deps-vulnerable",
            title="Vulnerable dependencies",
            severity=Severity.HIGH,
            category=Category.SECURITY,
            message="the package has a known vulnerability",
            location=Location(path="package-lock.json"),
            key="k",
            data={"fixed_in": "5.2.17"},
        )
        plain = diagnosis(f, app).plain
        assert "fixed_in   5.2.17" in plain and "finding    the package" in plain
        assert "fixed_in5" not in plain


async def test_g_jumps_to_first_repo_not_group_header(tmp_path: Path) -> None:
    app = make_app(tmp_path)
    async with app.run_test(size=(100, 31)) as pilot:
        await pilot.pause()
        d = app.screen
        assert isinstance(d, DashboardScreen)
        lst = d.query_one(TriageList)
        await pilot.press("G")
        await pilot.press("g")
        idx = lst.highlighted
        assert idx is not None and d._row_paths[idx]
        repos = len(d.visible_repos())
        await pilot.press("enter")
        await pilot.press("escape")
        assert len(d.visible_repos()) == repos  # ⏎ opened the card, did not collapse the group


async def test_repo_without_remote_says_so(tmp_path: Path) -> None:
    from repo_doctor.config import RootConfig
    from repo_doctor.forges.urls import SshConfig
    from repo_doctor.scanner import Scanner, ScanOptions

    rb = RepoBuilder.create(tmp_path / "projects" / "r")
    rb.write("a.txt", "a\n").commit("init")
    cfg = Config(roots=[RootConfig(path=str(tmp_path / "projects"))])
    result = await Scanner(
        cfg, ScanOptions(only=["forge-ci-failing"], offline=False), ssh_config=SshConfig()
    ).run()
    assert result.repos[0].skipped["forge-ci-failing"] == "the repository has no remote"
