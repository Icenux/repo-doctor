"""Overview, Sync, CLI and JSON report measure the state against the remote the same way (#285)."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from repo_doctor.config import Config, RootConfig
from repo_doctor.forges.urls import SshConfig
from repo_doctor.gitwrap import Git
from repo_doctor.models import RepoResult, RepoState
from repo_doctor.reports import jsonreport
from repo_doctor.scanner import Scanner, ScanOptions
from repo_doctor.sync import status, update_state
from repo_doctor.tui.util import git_state, remote_parts
from tests.factory import RepoBuilder, git
from tests.sample import NOW

pytestmark = pytest.mark.usefixtures("allow_file")


def _clone(tmp_path: Path, *, behind: int = 0) -> tuple[RepoBuilder, Path]:
    """Local clone tracking origin/main; origin has `behind` extra commits (fetched)."""
    bare = tmp_path / "up.git"
    git(tmp_path, "init", "-q", "--bare", "-b", "main", str(bare))
    other = RepoBuilder.create(tmp_path / "elsewhere")
    other.write("a.txt", "a\n").commit("init")
    other.remote("origin", str(bare))
    other.git("push", "-q", "-u", "origin", "main")
    local = RepoBuilder.create(tmp_path / "projects" / "proj")
    local.remote("origin", str(bare))
    local.git("fetch", "-q", "origin")
    local.git("checkout", "-q", "-B", "main", "--track", "origin/main")
    for i in range(behind):
        other.write(f"n{i}.txt", "n\n").commit(f"news {i}")
    if behind:
        other.git("push", "-q", "origin", "main")
        local.git("fetch", "-q", "origin")
    return local, bare


async def _scan(path: Path) -> RepoResult:
    cfg = Config(roots=[RootConfig(path=str(path))])
    result = await Scanner(cfg, ScanOptions(offline=True, now=NOW), ssh_config=SshConfig()).run()
    (repo,) = result.repos
    return repo


def _feature_with_commits(rb: RepoBuilder, n: int, *, back_to: str = "main") -> None:
    rb.git("checkout", "-q", "-b", "feat")
    for i in range(n):
        rb.write(f"f{i}.txt", "f\n").commit(f"feat {i}")
    rb.git("checkout", "-q", back_to)


async def test_other_branch_commits_are_not_shown_as_current_branch_ahead(
    tmp_path: Path,
) -> None:
    """Up to date on `main`, an unpushed commit only in `feat`: Sync "0 0", overview not `↑1`."""
    local, _bare = _clone(tmp_path)
    _feature_with_commits(local, 1)
    repo = await _scan(local.path)
    st = status(local.path)
    assert (st.state, st.ahead, st.behind) == ("clean", 0, 0)
    assert (repo.state.upstream, repo.state.ahead, repo.state.behind) == ("origin/main", 0, 0)
    assert repo.state.unpushed == st.unpushed == 1
    assert git_state(repo) == "⎇1"


async def test_behind_with_unpushed_feature_branches(tmp_path: Path) -> None:
    """Behind by 3 and unpushed work in another branch: both screens show the same "behind"."""
    local, _bare = _clone(tmp_path, behind=3)
    _feature_with_commits(local, 4)
    repo = await _scan(local.path)
    st = status(local.path)
    assert (st.state, st.ahead, st.behind) == ("behind", 0, 3)
    assert (repo.state.ahead, repo.state.behind) == (st.ahead, st.behind)
    assert git_state(repo) == "↓3 ⎇4"


async def test_current_branch_ahead_matches_sync(tmp_path: Path) -> None:
    local, _bare = _clone(tmp_path, behind=2)
    local.write("mine.txt", "m\n").commit("local")
    repo = await _scan(local.path)
    st = status(local.path)
    assert (st.state, st.ahead, st.behind) == ("diverged", 1, 2)
    assert (repo.state.ahead, repo.state.behind) == (1, 2)
    assert git_state(repo) == "↓2 ↑1"


async def test_second_remote_does_not_change_the_measure(tmp_path: Path) -> None:
    """Hosting as origin and a fork `upstream` with a different history: measured against `branch.main.remote`."""
    local, _bare = _clone(tmp_path)
    fork_src = RepoBuilder.create(tmp_path / "fork-src")
    fork_src.write("x.txt", "x\n").commit("foreign")
    for i in range(5):
        fork_src.write(f"x{i}.txt", "x\n").commit(f"foreign {i}")
    local.remote("upstream", str(fork_src.path))
    local.git("fetch", "-q", "upstream")
    repo = await _scan(local.path)
    st = status(local.path)
    assert (st.upstream, st.ahead, st.behind) == ("origin/main", 0, 0)
    assert (repo.state.upstream, repo.state.ahead, repo.state.behind) == ("origin/main", 0, 0)
    assert repo.state.unpushed == 0
    assert git_state(repo) == "clean"


async def test_no_upstream_and_json_report(tmp_path: Path) -> None:
    local, _bare = _clone(tmp_path)
    local.git("checkout", "-q", "-b", "solo")
    local.write("s.txt", "s\n").commit("solo")
    repo = await _scan(local.path)
    st = status(local.path)
    assert st.state == "no-upstream"
    assert (repo.state.upstream, repo.state.ahead, repo.state.behind) == (None, None, None)
    assert git_state(repo) == "↑1"  # no tracked branch: commits that are on no remote
    from repo_doctor.models import ScanResult

    data = json.loads(jsonreport.render(ScanResult(repos=[repo])))
    state = data["repos"][0]["state"]
    assert (state["upstream"], state["ahead"], state["behind"], state["unpushed"]) == (
        None,
        None,
        None,
        1,
    )


async def test_json_report_has_tracking_numbers(tmp_path: Path) -> None:
    from repo_doctor.models import ScanResult

    local, _bare = _clone(tmp_path, behind=2)
    repo = await _scan(local.path)
    state = json.loads(jsonreport.render(ScanResult(repos=[repo])))["repos"][0]["state"]
    assert (state["upstream"], state["ahead"], state["behind"]) == ("origin/main", 0, 2)


def test_tracking_detached_and_without_upstream(tmp_path: Path) -> None:
    rb = RepoBuilder.create(tmp_path / "r")
    rb.write("a", "a").commit()
    assert Git(rb.path).tracking() is None
    rb.git("checkout", "-q", "--detach")
    assert Git(rb.path).tracking() is None
    assert Git(rb.path).unpushed_total() == 0  # no remote


def test_update_state_takes_over_live_sync_status(tmp_path: Path) -> None:
    local, bare = _clone(tmp_path)
    state = RepoState(branch="main", unpushed=45)  # old scan result
    other = RepoBuilder.create(tmp_path / "other")
    other.remote("origin", str(bare))
    other.git("fetch", "-q", "origin")
    other.git("checkout", "-q", "-B", "main", "--track", "origin/main")
    other.write("z.txt", "z\n").commit("z")
    other.git("push", "-q", "origin", "main")
    st = status(local.path, fetch=True)
    assert (st.state, st.behind) == ("behind", 1)
    update_state(state, st)
    assert (state.upstream, state.ahead, state.behind, state.unpushed) == ("origin/main", 0, 1, 0)
    assert remote_parts(state) == ["↓1"]


def test_update_state_ignores_errors() -> None:
    from repo_doctor.sync import SyncStatus

    state = RepoState(unpushed=3)
    update_state(state, SyncStatus(path=Path("x"), name="x", state="error"))
    assert state.unpushed == 3 and state.ahead is None


def test_legacy_state_without_tracking_keeps_old_display() -> None:
    assert remote_parts(RepoState(unpushed=2)) == ["↑2"]
    assert remote_parts(RepoState()) == []
    assert remote_parts(RepoState(unpushed=5, ahead=5, behind=0, upstream="origin/main")) == ["↑5"]


async def test_sync_screen_updates_dashboard_state(tmp_path: Path) -> None:
    from repo_doctor.models import ScanResult
    from repo_doctor.tui.screens.sync import SyncScreen
    from tests.tui_helpers import make_app, settle

    local, _bare = _clone(tmp_path, behind=2)
    repo = RepoResult(
        path=str(local.path), name="proj", root="~", state=RepoState(branch="main", unpushed=45)
    )
    app = make_app(tmp_path, result=ScanResult(repos=[repo]))
    async with app.run_test(size=(140, 40)) as pilot:
        await pilot.press("7")
        await settle(app, pilot)
        assert isinstance(app.screen, SyncScreen)
        shown = app.result.repos[0]
        assert (shown.state.ahead, shown.state.behind, shown.state.unpushed) == (0, 2, 0)
        assert remote_parts(shown.state) == ["↓2"]
