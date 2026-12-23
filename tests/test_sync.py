"""Sync: fast-forward only, clean repos only; never a merge commit, rebase, reset or push."""

from __future__ import annotations

import stat
import sys
from pathlib import Path

import pytest

from repo_doctor import cli
from repo_doctor.sync import fast_forward, status
from tests.factory import RepoBuilder, git
from tests.tui_helpers import settle

pytestmark = pytest.mark.usefixtures("allow_file")


def _setup(tmp_path: Path, name: str = "victim") -> tuple[RepoBuilder, RepoBuilder]:
    """(local clone that is behind, clone from which new commits are pushed)."""
    upstream = tmp_path / f"{name}-up.git"
    git(tmp_path, "init", "-q", "--bare", "-b", "main", str(upstream))
    other = RepoBuilder.create(tmp_path / f"{name}-elsewhere")
    other.write("a.txt", "a\n").commit("init")
    other.remote("origin", str(upstream))
    other.git("push", "-q", "-u", "origin", "main")
    local = RepoBuilder.create(tmp_path / "projects" / name)
    local.remote("origin", str(upstream))
    local.git("fetch", "-q", "origin")
    local.git("checkout", "-q", "-B", "main", "--track", "origin/main")
    other.write("b.txt", "b\n").commit("second")
    other.write("a.txt", "a2\n").commit("third")
    other.git("push", "-q", "origin", "main")
    return local, other


def test_fast_forward_behind_repo(tmp_path: Path) -> None:
    local, other = _setup(tmp_path)
    before = local.head()
    st = status(local.path, fetch=True)
    assert st.state == "behind" and st.behind == 2 and st.can_fast_forward
    assert sorted(st.files) == ["a.txt", "b.txt"]
    result = fast_forward([local.path])
    assert result.updated == [(local.path, 2)]
    assert local.head() == other.head()  # exactly upstream – no merge commit
    assert git(local.path, "rev-list", "--count", f"{before}..HEAD").strip() == "2"
    assert (local.path / "a.txt").read_text() == "a2\n"
    assert status(local.path).state == "clean"


def test_hooks_never_run_during_fast_forward(tmp_path: Path) -> None:
    local, _ = _setup(tmp_path)
    marker = tmp_path / "HOOK"
    hook = local.path / ".git" / "hooks" / "post-merge"
    hook.write_text(f"#!/bin/sh\ntouch '{marker}'\n")
    hook.chmod(hook.stat().st_mode | stat.S_IEXEC)
    status(local.path, fetch=True)
    assert fast_forward([local.path]).updated
    assert not marker.exists()


@pytest.mark.parametrize(
    "case", ["dirty", "untracked-clash", "ignored-clash", "diverged", "filters", "worktree"]
)
def test_refused_cases_leave_repo_untouched(tmp_path: Path, case: str) -> None:
    local, _ = _setup(tmp_path)
    status(local.path, fetch=True)
    if case == "dirty":
        local.write("a.txt", "work in progress\n")
    elif case == "untracked-clash":
        local.write("b.txt", "my untracked\n")
    elif case == "ignored-clash":
        (local.path / ".git" / "info").mkdir(exist_ok=True)
        (local.path / ".git" / "info" / "exclude").write_text("b.txt\n")
        local.write("b.txt", "MYSECRET\n")  # ignored local file (e.g. .env)
    elif case == "diverged":
        local.write("c.txt", "c").commit("local")
    elif case == "filters":
        local.git("config", "filter.secret.smudge", "cat")
    else:  # a foreign .git/config redirects the working tree (e.g. to $HOME)
        victim = tmp_path / "victim-home"
        victim.mkdir()
        (victim / "a.txt").write_text("a\n")
        local.git("config", "core.worktree", str(victim))
    before = local.snapshot()
    st = status(local.path)
    assert not st.can_fast_forward and st.reason
    result = fast_forward([local.path])
    assert result.updated == [] and result.skipped
    assert local.snapshot() == before
    if case == "worktree":
        assert sorted(p.name for p in (tmp_path / "victim-home").iterdir()) == ["a.txt"]


def test_other_states(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    local, _ = _setup(tmp_path)
    assert status(local.path).state == "clean"  # without fetch it does not know about new commits
    local.write("x", "x").commit("ahead")
    assert status(local.path).state == "ahead"
    local.git("checkout", "-q", "--detach")
    assert status(local.path).state == "detached"
    local.git("checkout", "-q", "-b", "no-upstream")
    assert status(local.path).state == "no-upstream"
    monkeypatch.setenv("GIT_TEST_ASSUME_DIFFERENT_OWNER", "1")
    st = status(local.path)
    assert st.state == "untrusted" and not st.can_fast_forward


def test_reverified_before_apply(tmp_path: Path) -> None:
    local, _ = _setup(tmp_path)
    assert status(local.path, fetch=True).can_fast_forward
    local.write("a.txt", "change between preview and confirmation\n")
    result = fast_forward([local.path])
    assert result.updated == [] and "uncommitted" in result.skipped[0][1]


def test_cli_sync(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    local, other = _setup(tmp_path)
    root = str(tmp_path / "projects")
    assert cli.main(["sync", root]) == 0  # default without fetch – sees nothing new
    assert "up to date" in capsys.readouterr().out
    assert cli.main(["sync", root, "--fetch"]) == 0
    out = capsys.readouterr().out
    assert "behind" in out and "catches up 2 commits" in out and "Nothing was changed" in out
    assert cli.main(["sync", str(tmp_path / "missing")]) == 2
    assert local.head() != other.head()
    assert cli.main(["sync", root, "--apply"]) == 0
    assert "Fast-forwarded: 1 repo" in capsys.readouterr().out
    assert local.head() == other.head()


@pytest.mark.skipif(sys.platform == "win32", reason="paths")
@pytest.mark.parametrize("size", [(80, 24), (160, 48)], ids=["80x24", "160x48"])
def test_sync_screen_snapshot(snap_compare: object, tmp_path: Path, size: tuple[int, int]) -> None:
    from repo_doctor.models import RepoResult, ScanResult
    from tests.tui_helpers import make_app

    behind, _ = _setup(tmp_path, "behind")
    git(behind.path, "fetch", "-q", "origin")
    diverged, _ = _setup(tmp_path, "diverged")
    git(diverged.path, "fetch", "-q", "origin")
    diverged.write("c.txt", "c").commit("local")
    clean, _ = _setup(tmp_path, "current")
    result = ScanResult(
        repos=[
            RepoResult(path=str(r.path), name=r.path.name, root="~")
            for r in (behind, diverged, clean)
        ]
    )

    async def run_before(pilot: object) -> None:
        await pilot.press("7")  # type: ignore[attr-defined]
        await settle(pilot.app, pilot)  # type: ignore[attr-defined]

    app = make_app(tmp_path, result=result)
    assert snap_compare(app, terminal_size=size, run_before=run_before)  # type: ignore[operator]


async def test_sync_screen_confirm_default_cancel_then_apply(tmp_path: Path) -> None:
    from repo_doctor.models import RepoResult, ScanResult
    from repo_doctor.tui.screens.dialogs import ConfirmDialog
    from repo_doctor.tui.screens.sync import SyncScreen
    from tests.tui_helpers import make_app

    local, other = _setup(tmp_path)
    result = ScanResult(repos=[RepoResult(path=str(local.path), name="victim", root="~")])
    app = make_app(tmp_path, result=result)
    async with app.run_test(size=(140, 40)) as pilot:
        await pilot.press("7")
        await settle(app, pilot)
        screen = app.screen
        assert isinstance(screen, SyncScreen)
        assert screen.chosen() == []  # without fetch the repo is "up to date"
        await pilot.press("f")
        await settle(app, pilot)
        assert [s.name for s in screen.chosen()] == ["victim"]
        await pilot.press("enter")
        await pilot.pause()
        assert isinstance(app.screen, ConfirmDialog)
        await pilot.press("enter")  # Cancel
        await pilot.pause()
        assert local.head() != other.head()
        await pilot.press("enter")
        await pilot.pause()
        await pilot.press("tab", "enter")
        await settle(app, pilot)
    assert local.head() == other.head()
