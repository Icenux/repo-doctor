"""Ignorovaná repa (#299), důkladný sken repa (#300) a skryté nálezy na kartě (#301)."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import respx
from textual.widgets import Tree

from repo_doctor import mirrors
from repo_doctor.config import AllowEntry, Config, RootConfig
from repo_doctor.forges.urls import SshConfig
from repo_doctor.gitwrap import Git, _allow_protocols
from repo_doctor.httpclient import HttpClient, ResponseCache
from repo_doctor.models import ScanResult
from repo_doctor.scanner import ScanEvent, Scanner, ScanOptions
from repo_doctor.scoring import Band
from repo_doctor.tui.screens.dashboard import DashboardScreen
from repo_doctor.tui.screens.detail import HIDDEN_KEY, DetailScreen
from repo_doctor.tui.triage_model import IGNORED_KEY, TriageState, build_groups
from tests.factory import RepoBuilder, git
from tests.sample import NOW, F, repo, sample_result
from tests.tui_helpers import FakeScanner, make_app, notes, screen_text


def _result() -> ScanResult:
    return ScanResult(
        repos=[
            repo("bad", "projekty", [F("license-missing", "chybí LICENSE")]),
            repo("clean", "projekty", []),
            repo("quiet", "projekty", []),
        ]
    )


# ----------------------------------------------------------------------------- #299
def test_ignored_repo_has_own_group_below_no_findings() -> None:
    result = _result()
    bad = result.repos[0]
    groups = build_groups(result, TriageState(), ignored={bad.path})
    keys = [g.key for g in groups]
    assert keys == [Band.NONE.value, IGNORED_KEY]
    ignored = groups[1]
    assert ignored.ignored and [r.name for r in ignored.repos] == ["bad"]
    assert bad.findings  # nálezy zůstávají, jde jen o vzhled


def test_ignored_repo_stays_in_its_group_when_grouped_by_folder() -> None:
    result = _result()
    state = TriageState(group_by="root")
    groups = build_groups(result, state, ignored={result.repos[0].path})
    assert len(groups) == 1 and len(groups[0].repos) == 3


async def test_dashboard_i_ignores_repo_and_saves_it(tmp_path: Path) -> None:
    app = make_app(tmp_path, result=_result())
    async with app.run_test(size=(160, 48)) as pilot:
        await pilot.pause()
        dash = app.screen
        assert isinstance(dash, DashboardScreen)
        assert app.selected_repo is not None
        path = app.selected_repo.path
        await pilot.press("i")
        await pilot.pause()
        assert app.config.ui.ignored_repos == [path]
        assert "ignored_repos" in (tmp_path / "config.toml").read_text()
        assert "IGNOROVANÁ" in screen_text(app)
        await pilot.press("i")
        await pilot.pause()
        assert app.config.ui.ignored_repos == []
        assert "IGNOROVANÁ" not in screen_text(app)


# ----------------------------------------------------------------------------- #300
async def test_repo_scan_fetches_and_wants_fresh_hosting_data(tmp_path: Path) -> None:
    seen: list[ScanOptions] = []
    result = sample_result()

    def factory(config: Config, options: ScanOptions, on_event: Any) -> FakeScanner:
        seen.append(options)
        return FakeScanner(result.repos[:1], on_event, delay=0)

    app = make_app(tmp_path, result=result, scanner_factory=factory)
    async with app.run_test(size=(160, 48)) as pilot:
        await pilot.pause()
        app.selected_path = result.repos[0].path
        await pilot.press("r")
        await app.workers.wait_for_complete()
        await pilot.pause()
        await pilot.press("R")
        await app.workers.wait_for_complete()
    single, full = seen
    assert single.fetch and single.fresh and not single.offline
    assert not full.fetch and not full.fresh


async def test_repo_scan_offline_says_so(tmp_path: Path) -> None:
    seen: list[ScanOptions] = []
    result = sample_result()

    def factory(config: Config, options: ScanOptions, on_event: Any) -> FakeScanner:
        seen.append(options)
        return FakeScanner(result.repos[:1], on_event, delay=0)

    app = make_app(tmp_path, result=result, scanner_factory=factory, offline=True)
    async with app.run_test(size=(160, 48)) as pilot:
        await pilot.pause()
        app.selected_path = result.repos[0].path
        await pilot.press("r")
        await app.workers.wait_for_complete()
        await pilot.pause()
        assert seen[0].offline and not seen[0].fresh
        assert any("offline" in str(n.message if hasattr(n, "message") else n) for n in notes(app))


async def test_repo_scan_behind_remote_points_to_sync(tmp_path: Path) -> None:
    result = sample_result()
    behind = result.repos[0].model_copy(deep=True)
    behind.state.behind = 3

    def factory(config: Config, options: ScanOptions, on_event: Any) -> FakeScanner:
        return FakeScanner([behind], on_event, delay=0)

    app = make_app(tmp_path, result=result, scanner_factory=factory)
    async with app.run_test(size=(160, 48)) as pilot:
        await pilot.pause()
        app.selected_path = behind.path
        await pilot.press("r")
        await app.workers.wait_for_complete()
        await pilot.pause()
        texts = [str(getattr(n, "message", getattr(n, "text", n))) for n in notes(app)]
        assert any("3 commity pozadu" in t and "Synchronizace" in t for t in texts), texts


@respx.mock
async def test_revalidate_asks_hosting_but_keeps_cache(tmp_path: Path) -> None:
    route = respx.get("https://api.test/x").respond(json={"a": 1}, headers={"ETag": '"v1"'})
    async with HttpClient(base_url="https://api.test", cache=ResponseCache(tmp_path)) as c:
        assert await c.get_json("/x") == {"a": 1}
        c.revalidate = True
        assert await c.get_json("/x") == {"a": 1}
        assert route.calls[-1].request.headers.get("if-none-match") == '"v1"'
    assert route.call_count == 2
    async with HttpClient(base_url="https://api.test", cache=ResponseCache(tmp_path)) as c:
        assert await c.get_json("/x") == {"a": 1}  # běžný sken bere mezipaměť dál
    assert route.call_count == 2


def test_mirror_refresh_takes_hosting_state(tmp_path: Path) -> None:
    origin = RepoBuilder.create(tmp_path / "origin")
    origin.write("a.txt", "1\n").commit()
    git(tmp_path, "clone", "-q", str(origin.path), str(tmp_path / "mirror"))
    origin.write("a.txt", "2\n").commit()
    _allow_protocols("file")  # lokální „hosting“; conftest povolení po testu vrátí
    mirrors.refresh(Git(tmp_path / "mirror"))
    assert (tmp_path / "mirror" / "a.txt").read_text() == "2\n"


async def test_offline_repo_scan_skips_fetch(tmp_path: Path) -> None:
    """Offline sken repa fetch nezkouší, i když ho TUI chce (#300)."""
    events: list[ScanEvent] = []
    rb = RepoBuilder.create(tmp_path / "proj")
    rb.write("README.md", "x\n").commit()
    cfg = Config(roots=[RootConfig(path=str(tmp_path))])
    opts = ScanOptions(offline=True, now=NOW, fetch=True, fresh=True, only=["license-missing"])
    res = await Scanner(cfg, opts, on_event=events.append, ssh_config=SshConfig()).run()
    assert "fetch" not in res.repos[0].errors  # offline: fetch se nezkouší


# ----------------------------------------------------------------------------- #301
async def test_scanner_keeps_hidden_findings(tmp_path: Path) -> None:
    rb = RepoBuilder.create(tmp_path / "proj")
    rb.write("README.md", "x\n").commit()
    cfg = Config(roots=[RootConfig(path=str(tmp_path))])
    opts = ScanOptions(offline=True, now=NOW, only=["license-missing"])
    first = (await Scanner(cfg, opts, ssh_config=SshConfig()).run()).repos[0]
    (finding,) = first.findings
    fp = finding.fingerprint(first.name)
    cfg2 = Config(roots=cfg.roots, allowlist=[AllowEntry(hash=fp, reason="test")])
    second = (await Scanner(cfg2, opts, ssh_config=SshConfig()).run()).repos[0]
    assert second.findings == [] and second.allowlisted == 1
    assert [f.fingerprint(second.name) for f in second.hidden] == [fp]
    assert second.score == 100


def _hidden_node(screen: DetailScreen) -> Any:
    tree: Tree[Any] = screen.query_one(Tree)
    return next(n for n in tree.root.children if n.data == HIDDEN_KEY)


async def test_card_hides_shows_and_restores_finding(tmp_path: Path) -> None:
    app = make_app(tmp_path, result=_result())
    async with app.run_test(size=(160, 48)) as pilot:
        await pilot.pause()
        app.open_detail(app.result.repos[0].path)
        await pilot.pause()
        screen = app.screen
        assert isinstance(screen, DetailScreen) and screen.repo is not None
        target = screen.current
        assert target is not None and target.check_id == "license-missing"
        before = screen.repo.score
        await pilot.press("a")
        await pilot.pause()
        await pilot.press("p")  # planý poplach
        await pilot.pause()
        assert screen.repo.findings == [] and screen.repo.score == 100 and before != 100
        node = _hidden_node(screen)
        assert not node.is_expanded  # skryté jsou sbalené
        assert "SKRYTÉ (ALLOWLIST) · 1" in node.label.plain
        node.expand()
        await pilot.pause()
        screen.query_one(Tree).move_cursor(node.children[0])
        await pilot.pause()
        assert screen.current is not None
        assert screen.current.fingerprint(screen.repo.name) == target.fingerprint("bad")
        text = screen_text(app)
        assert "skryto" in text and "vrátit mezi nálezy" in text
        await pilot.press("a")  # vrátí bez dialogu
        await pilot.pause()
        assert app.screen is screen
        assert app.config.allowlist == []
        assert [f.check_id for f in screen.repo.findings] == ["license-missing"]
        assert screen.repo.hidden == [] and screen.repo.allowlisted == 0
        assert screen.repo.score == before


async def test_card_old_scan_without_hidden_findings_asks_for_rescan(tmp_path: Path) -> None:
    result = _result()
    result.repos[1].allowlisted = 2  # uložený sken ze starší verze: jen počet
    app = make_app(tmp_path, result=result)
    async with app.run_test(size=(160, 48)) as pilot:
        await pilot.pause()
        app.open_detail(result.repos[1].path)
        await pilot.pause()
        screen = app.screen
        assert isinstance(screen, DetailScreen)
        node = _hidden_node(screen)
        node.expand()
        await pilot.pause()
        assert "po skenu repa (r)" in screen_text(app)
