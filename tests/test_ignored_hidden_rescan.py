"""Ignored repos (#299), thorough repo scan (#300) and hidden findings on the card (#301)."""

from __future__ import annotations

import shutil
from pathlib import Path
from typing import Any

import respx

from repo_doctor import mirrors
from repo_doctor.config import AllowEntry, Config, RootConfig
from repo_doctor.forges.urls import SshConfig
from repo_doctor.gitwrap import Git, _allow_protocols
from repo_doctor.httpclient import HttpClient, ResponseCache
from repo_doctor.models import ScanResult
from repo_doctor.scanner import ScanEvent, Scanner, ScanOptions
from repo_doctor.scoring import Band
from repo_doctor.tui.screens.dashboard import DashboardScreen
from repo_doctor.tui.screens.detail import DetailScreen
from repo_doctor.tui.screens.dialogs import ConfirmDialog
from repo_doctor.tui.screens.hidden import UNKNOWN_DATE, HiddenScreen
from repo_doctor.tui.triage_model import IGNORED_KEY, TriageState, build_groups
from tests.factory import RepoBuilder, git
from tests.sample import NOW, F, repo, sample_result
from tests.tui_helpers import FakeScanner, make_app, notes, screen_text


def _result() -> ScanResult:
    return ScanResult(
        repos=[
            repo("bad", "projects", [F("license-missing", "LICENSE missing")]),
            repo("clean", "projects", []),
            repo("quiet", "projects", []),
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
    assert bad.findings  # findings stay, this is only about display


def test_ignored_repo_stays_in_its_group_when_grouped_by_folder() -> None:
    result = _result()
    state = TriageState(group_by="root")
    groups = build_groups(result, state, ignored={result.repos[0].path})
    assert len(groups) == 1 and len(groups[0].repos) == 3


def test_ignored_row_is_grey_not_green() -> None:
    """The ignored row and its group header are grey in every part (#299) – the green dim of
    the palette read as a colour, not as grey."""
    from rich.color import Color
    from rich.console import Console

    from repo_doctor.tui.theme import PALETTE
    from repo_doctor.tui.widgets.triage import Columns, group_header, repo_row

    grey = Color.parse(PALETTE.ignored).get_truecolor()
    assert grey.red == grey.green == grey.blue  # really grey, no hue
    result = _result()
    bad = result.repos[0]
    group = build_groups(result, TriageState(), ignored={bad.path})[1]
    cols = Columns(width=140, show_activity=True, show_host=True)
    console = Console(width=200, color_system="truecolor")
    for text in (
        repo_row(bad, cols, PALETTE, ignored=True),
        group_header(group, 140, PALETTE, collapsed=False, toggle_key="z"),
    ):
        coloured = [s for s in text.render(console) if s.text.strip() and s.style and s.style.color]
        assert coloured
        for seg in coloured:
            assert seg.style is not None and seg.style.color is not None
            assert seg.style.color.get_truecolor() == grey, seg.text


async def test_dashboard_i_ignores_repo_and_saves_it(tmp_path: Path) -> None:
    app = make_app(tmp_path, result=_result())
    async with app.run_test(size=(160, 48)) as pilot:
        await pilot.pause()
        dash = app.screen
        assert isinstance(dash, DashboardScreen)
        assert app.selected_repo is not None
        path = app.selected_repo.path
        assert "ignore / unignore" in screen_text(app)  # the key is in the bar at the bottom
        await pilot.press("i")
        await pilot.pause()
        assert app.config.ui.ignored_repos == [path]
        assert "ignored_repos" in (tmp_path / "config.toml").read_text()
        assert "IGNORED" in screen_text(app)
        await pilot.press("i")
        await pilot.pause()
        assert app.config.ui.ignored_repos == []
        assert "IGNORED" not in screen_text(app)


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


async def test_repo_scan_offline_still_downloads_current_version(tmp_path: Path) -> None:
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
        opt = seen[0]
        assert opt.offline and opt.fetch and opt.git_online and not opt.fresh
        assert any("current version downloaded" in _text(n) for n in notes(app))


def _text(n: Any) -> str:
    return str(getattr(n, "message", getattr(n, "text", n)))


def _behind_clone(tmp_path: Path) -> tuple[RepoBuilder, Path]:
    origin = RepoBuilder.create(tmp_path / "origin")
    origin.write("a.txt", "1\n").commit()
    clone = tmp_path / "projects" / "clone"
    clone.parent.mkdir()
    git(tmp_path, "clone", "-q", str(origin.path), str(clone))
    origin.write("LICENSE", "MIT\n").commit()
    _allow_protocols("file")
    git(clone, "fetch", "-q")
    return origin, clone


async def test_repo_scan_behind_offers_catch_up_and_rescans(tmp_path: Path) -> None:
    _, clone = _behind_clone(tmp_path)
    behind = repo("clone", "projects", [F("license-missing", "LICENSE missing")])
    behind.path = str(clone)
    behind.state.behind = 1
    scans: list[ScanOptions] = []

    def factory(config: Config, options: ScanOptions, on_event: Any) -> FakeScanner:
        scans.append(options)
        fresh = behind.model_copy(deep=True)
        if len(scans) > 1:  # after catching up: current version, LICENSE is there
            fresh.findings, fresh.state.behind = [], 0
        return FakeScanner([fresh], on_event, delay=0)

    app = make_app(tmp_path, result=ScanResult(repos=[behind]), scanner_factory=factory)
    async with app.run_test(size=(160, 48)) as pilot:
        await pilot.pause()
        app.selected_path = behind.path
        await pilot.press("r")
        await app.workers.wait_for_complete()
        await pilot.pause()
        assert isinstance(app.screen, ConfirmDialog)
        assert "1 commit behind" in screen_text(app)
        await pilot.press("l", "enter")  # the default is Cancel, confirm
        await pilot.pause()
        await app.workers.wait_for_complete()
        await pilot.pause()
        await app.workers.wait_for_complete()
    assert (clone / "LICENSE").read_text() == "MIT\n"  # working tree caught up
    assert len(scans) == 2 and app.repo(behind.path).findings == []  # type: ignore[union-attr]


async def test_repo_scan_behind_cancel_keeps_tree(tmp_path: Path) -> None:
    _, clone = _behind_clone(tmp_path)
    behind = repo("clone", "projects", [])
    behind.path = str(clone)
    behind.state.behind = 1

    def factory(config: Config, options: ScanOptions, on_event: Any) -> FakeScanner:
        return FakeScanner([behind.model_copy(deep=True)], on_event, delay=0)

    app = make_app(tmp_path, result=ScanResult(repos=[behind]), scanner_factory=factory)
    async with app.run_test(size=(160, 48)) as pilot:
        await pilot.pause()
        app.selected_path = behind.path
        await pilot.press("r")
        await app.workers.wait_for_complete()
        await pilot.pause()
        await pilot.press("enter")  # Cancel
        await pilot.pause()
        assert any("not caught up" in _text(n) for n in notes(app))
    assert not (clone / "LICENSE").exists()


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
        assert await c.get_json("/x") == {"a": 1}  # a regular scan keeps using the cache
    assert route.call_count == 2


def test_mirror_refresh_takes_hosting_state(tmp_path: Path) -> None:
    origin = RepoBuilder.create(tmp_path / "origin")
    origin.write("a.txt", "1\n").commit()
    git(tmp_path, "clone", "-q", str(origin.path), str(tmp_path / "mirror"))
    origin.write("a.txt", "2\n").commit()
    _allow_protocols("file")  # local "hosting"; conftest reverts the permission after the test
    mirrors.refresh(Git(tmp_path / "mirror"))
    assert (tmp_path / "mirror" / "a.txt").read_text() == "2\n"


async def test_offline_repo_scan_skips_fetch(tmp_path: Path) -> None:
    """An offline repo scan does not try fetch, even when the TUI wants it (#300)."""
    events: list[ScanEvent] = []
    rb = RepoBuilder.create(tmp_path / "proj")
    rb.write("README.md", "x\n").commit()
    cfg = Config(roots=[RootConfig(path=str(tmp_path))])
    opts = ScanOptions(offline=True, now=NOW, fetch=True, fresh=True, only=["license-missing"])
    res = await Scanner(cfg, opts, on_event=events.append, ssh_config=SshConfig()).run()
    assert "fetch" not in res.repos[0].errors  # offline: fetch is not tried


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


async def test_card_hides_finding_and_hidden_screen_shows_what_when_why(tmp_path: Path) -> None:
    from datetime import date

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
        await pilot.press("p")  # false positive
        await pilot.pause()
        assert screen.repo.findings == [] and screen.repo.score == 100 and before != 100
        (entry,) = app.config.allowlist
        assert entry.added == date.today()
        text = screen_text(app)
        assert "⊘ 1 hidden (h)" in text  # visible in the findings title, not buried at the bottom
        assert "hidden (1)" in text  # and in the bar
        await pilot.press("h")
        await pilot.pause()
        hidden = app.screen
        assert isinstance(hidden, HiddenScreen)
        text = screen_text(app)
        assert "1 finding hidden by the allowlist" in text
        assert "license-missing" in text  # what
        assert date.today().isoformat() in text  # when
        assert "false positive" in text  # why
        await pilot.press("a")  # restores without a dialog
        await pilot.pause()
        assert app.screen is hidden
        assert app.config.allowlist == []
        assert "Nothing is hidden in this repo." in screen_text(app)
        await pilot.press("escape")
        await pilot.pause()
        back: object = app.screen
        assert back is screen
        assert [f.check_id for f in screen.repo.findings] == ["license-missing"]
        assert screen.repo.hidden == [] and screen.repo.allowlisted == 0
        assert screen.repo.score == before
        assert "hidden (h)" not in screen_text(app)


async def test_hidden_screen_old_entry_and_old_scan(tmp_path: Path) -> None:
    result = _result()
    result.repos[1].allowlisted = 1  # a saved scan from an older version: only the count
    app = make_app(tmp_path, result=result)
    app.config = app.config.model_copy(
        update={
            "allowlist": [
                AllowEntry(hash="ab" * 8, reason="test data", check="stashes", repo="clean")
            ]
        }
    )
    async with app.run_test(size=(160, 48)) as pilot:
        await pilot.pause()
        app.open_detail(result.repos[1].path)
        await pilot.pause()
        await pilot.press("h")
        await pilot.pause()
        assert isinstance(app.screen, HiddenScreen)
        text = screen_text(app)
        assert "stashes" in text and "test data" in text
        assert UNKNOWN_DATE in text  # an entry from before the date was recorded
        assert "scan the repo (r)" in text


# ----------------------------------------------------------------------------- copy from the hosting
def _mirror(tmp_path: Path) -> tuple[RepoBuilder, Path]:
    origin = RepoBuilder.create(tmp_path / "origin")
    origin.write("README.md", "x\n").commit()
    path = mirrors.mirror_path("github", "someone/proj")
    path.parent.mkdir(parents=True)
    git(tmp_path, "clone", "-q", str(origin.path), str(path))
    origin.write("LICENSE", "MIT\n").commit()  # fix merged on the hosting
    _allow_protocols("file")
    return origin, path.resolve()


async def _scan_copy(path: Path, **kw: Any) -> Any:
    from repo_doctor.discovery import DiscoveredRepo

    cfg = Config()
    opts = ScanOptions(now=NOW, only=["license-missing"], fetch=True, **kw)
    target = [DiscoveredRepo(path=path, root="github:", display=str(path))]
    return (await Scanner(cfg, opts, ssh_config=SshConfig()).run([], target)).repos[0]


async def test_hosting_copy_is_refreshed_before_check_even_offline(tmp_path: Path) -> None:
    _, path = _mirror(tmp_path)
    res = await _scan_copy(path, offline=True, git_online=True)
    assert res.hosting_only and res.stale_copy is None
    assert res.findings == [] and res.score == 100  # the current version with LICENSE is checked


async def test_hosting_copy_that_cannot_be_refreshed_is_not_checked(tmp_path: Path) -> None:
    origin, path = _mirror(tmp_path)
    shutil.rmtree(origin.path)  # hosting unreachable
    res = await _scan_copy(path)
    assert res.stale_copy and "can't be updated" in res.stale_copy
    assert res.score is None and res.findings == []  # an old commit is not presented as current


# ----------------------------------------------------------------------------- config.toml
def test_store_sees_external_edit_and_does_not_overwrite_it(tmp_path: Path) -> None:
    from repo_doctor.config import ConfigStore

    path = tmp_path / "config.toml"
    path.write_text('[[roots]]\npath = "~/projects"\n')
    store = ConfigStore(path)
    store.load()
    assert store.reload_if_changed() is None
    path.write_text('[[roots]]\npath = "~/elsewhere"\n')  # an editor outside the app
    assert store.changed_on_disk
    store.set_value("ui", "show_preview", False)  # a write from the app
    text = path.read_text()
    assert "~/elsewhere" in text and "show_preview = false" in text
    assert store.reload_if_changed() is None


async def test_app_reloads_config_changed_outside(tmp_path: Path) -> None:
    app = make_app(tmp_path)
    async with app.run_test(size=(160, 48)) as pilot:
        await pilot.pause()
        cfg = tmp_path / "config.toml"
        cfg.write_text(cfg.read_text() + "\n[ui]\nshow_preview = false\n")
        app.reload_config_from_disk()
        await pilot.pause()
        assert app.config.ui.show_preview is False
        assert any("settings reloaded" in _text(n) for n in notes(app))
        cfg.write_text("[ui\n")  # broken file
        app.reload_config_from_disk()
        app.reload_config_from_disk()
        await pilot.pause()
        assert app.config.ui.show_preview is False  # the previous settings apply
        errors = [
            n
            for n in notes(app)
            if "is invalid" in _text(n) or "is invalid" in str(getattr(n, "title", ""))
        ]
        assert len(errors) == 1
