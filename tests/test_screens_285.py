"""Other screens (#285): tabs, hosting-only repo, cleanup, card, remote repos,
settings, help and hostings."""

from __future__ import annotations

import io
import threading
from pathlib import Path
from typing import Any

import pytest
from rich.console import Console
from textual.containers import VerticalScroll
from textual.widgets import DataTable, Input, SelectionList, Static

from repo_doctor import words
from repo_doctor.cleanup import RepoCleanup
from repo_doctor.forges.base import ForgeRepo
from repo_doctor.keymap import BY_ID
from repo_doctor.models import RepoResult, ScanResult
from repo_doctor.tui.progress import repo_progress
from repo_doctor.tui.screens.base import TAB_SCREENS
from repo_doctor.tui.screens.cleanup import CleanupScreen
from repo_doctor.tui.screens.dashboard import DashboardScreen
from repo_doctor.tui.screens.detail import DetailScreen, id_cell
from repo_doctor.tui.screens.export import ExportScreen
from repo_doctor.tui.screens.forges import ForgesScreen
from repo_doctor.tui.screens.help import HelpScreen
from repo_doctor.tui.screens.remote import RemoteScreen
from repo_doctor.tui.screens.settings import SettingsScreen
from repo_doctor.tui.theme import PALETTE
from repo_doctor.tui.widgets.keybar import KeyBar
from repo_doctor.tui.widgets.triage import preview_text
from tests.sample import F, sample_result
from tests.tui_helpers import make_app, screen_text, settle, wait_until

TABS = ["folders", "forges", "remote", "settings", "export", "cleanup", "sync", "tools"]


def context(app: Any) -> str:
    return str(getattr(app.screen, "help_context", ""))


def lines(app: Any) -> list[str]:
    return [s.text for s in app.screen._compositor.render_strips()]


# ---------------------------------------------------------------- 1. tab keys


def test_tab_list_matches() -> None:
    assert set(TABS) == TAB_SCREENS


@pytest.mark.parametrize("start", TABS)
async def test_every_tab_key_works_from_every_screen(tmp_path: Path, start: str) -> None:
    """Every tab key works from every screen right after opening (#285: 4 on Export)."""
    app = make_app(tmp_path)
    async with app.run_test(size=(150, 45)) as pilot:
        await pilot.pause()
        for target in ["dashboard", *TABS]:
            await pilot.press(BY_ID[f"screen_{start}"].key)
            await pilot.pause()
            assert context(app) == start
            key = BY_ID["screen_overview" if target == "dashboard" else f"screen_{target}"].key
            await pilot.press(key)
            await pilot.pause()
            if target == "dashboard":
                assert isinstance(app.screen, DashboardScreen), (start, target)
            else:
                assert context(app) == target, (start, target, app.focused)


async def test_tab_keys_work_after_export(tmp_path: Path) -> None:
    """Export from the path field (Enter) returns focus to the format: the next `4` opens
    Settings instead of being typed into the path."""
    target = tmp_path / "report.md"
    app = make_app(tmp_path)
    async with app.run_test(size=(150, 45)) as pilot:
        await pilot.pause()
        await pilot.press("5")
        await pilot.pause()
        screen = app.screen
        assert isinstance(screen, ExportScreen)
        path = screen.query_one("#path", Input)
        path.focus()
        path.value = str(target)
        await pilot.press("enter")
        await pilot.pause()
        assert target.is_file()
        await pilot.press("4")
        await pilot.pause()
        assert isinstance(app.screen, SettingsScreen)
        assert path.value == str(target)


# ---------------------------------------------------------------- 2. hosting-only repo


def _hosting_only() -> tuple[ScanResult, RepoResult]:
    result = sample_result()
    repo = result.repos[0]
    assert any(f.fixable for f in repo.findings)
    repo.hosting_only = True
    return result, repo


def test_hosting_only_preview_offers_clone() -> None:
    _result, repo = _hosting_only()
    text = preview_text(repo, 150, PALETTE, key_of=lambda a: BY_ID[a].key).plain
    assert "clone (remote repos)" in text
    assert text.count("treatment fixes by itself") == text.count(
        "after cloning, treatment fixes by itself"
    )
    assert "publishing:" not in text
    assert "after cloning, treatment fixes by itself: 3 findings" in text
    # an ordinary repo still offers treatment
    repo.hosting_only = False
    plain = preview_text(repo, 150, PALETTE, key_of=lambda a: BY_ID[a].key).plain
    assert "treatment fixes by itself: 3 findings" in plain and "clone" not in plain


def test_hosting_only_progress_starts_with_clone() -> None:
    steps = repo_progress(None, hosting_only=True)
    assert [(s.label, s.state) for s in steps] == [
        ("scan", "done"),
        ("clone", "current"),
        ("treatment", "todo"),
    ]
    normal = repo_progress(None)
    assert [s.state for s in normal][:2] == ["done", "current"] and normal[1].label == "treatment"


async def test_hosting_only_card_key_bar_and_stages(tmp_path: Path) -> None:
    result, repo = _hosting_only()
    app = make_app(tmp_path, result=result)
    async with app.run_test(size=(150, 45)) as pilot:
        await pilot.pause()
        app.open_detail(repo.path)
        await settle(app, pilot)
        screen = app.screen
        assert isinstance(screen, DetailScreen)
        items = screen.query_one(KeyBar).items
        ids = [i if isinstance(i, str) else i[0] for i in items]
        assert ids[0] == "screen_remote" and "open_fix" not in ids and "publish_open" not in ids
        text = screen_text(app)
        assert "clone (remote repos)" in text
        assert "● clone" in text and "● treatment" not in text
        assert "treatment (3 fixes)" not in text


# ---------------------------------------------------------------- 3. cleanup


async def test_cleanup_progress_header_and_session_cache(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from repo_doctor.tui.screens import cleanup as cleanup_screen

    repos = []
    for name in ("alpha", "beta", "gamma"):
        (tmp_path / name).mkdir()
        repos.append(RepoResult(path=str(tmp_path / name), name=name, root="~"))
    calls: list[str] = []
    gate = threading.Event()

    def inspect(path: Path, names: object) -> RepoCleanup:
        calls.append(path.name)
        gate.wait(10)
        return RepoCleanup(path)

    monkeypatch.setattr(cleanup_screen, "inspect_repo", inspect)
    app = make_app(tmp_path, result=ScanResult(repos=repos))
    async with app.run_test(size=(150, 45)) as pilot:
        await pilot.pause()
        await pilot.press("6")
        await wait_until(pilot, lambda: calls, "the first repo is being walked")
        await pilot.pause()
        screen = app.screen
        assert isinstance(screen, CleanupScreen)
        # the table header is visible right away and the progress says how many repos are done
        # and which are running
        assert len(screen.query_one(DataTable).columns) == 5
        summary = str(screen.query_one("#cleanup-summary", Static).render())
        assert "Calculating sizes… 0/3 · alpha" in summary
        assert "folder" in screen_text(app)
        gate.set()
        await settle(app, pilot)
        assert screen.loaded and len(calls) == 3
        # returning to the screen does not compute again
        await pilot.press("escape", "6")
        await settle(app, pilot)
        again = app.screen
        assert isinstance(again, CleanupScreen) and again is not screen
        assert again.loaded and len(calls) == 3
        # an explicit reload (ctrl+r) does
        await pilot.press("ctrl+r")
        await settle(app, pilot)
        assert len(calls) == 6
        # a new scan discards the result
        app._results_changed(None)
        assert app.cleanup_cache is None


# ---------------------------------------------------------------- 4. repo card: check id


def test_long_check_id_never_glues_to_message() -> None:
    assert id_cell("secrets-tree", 14) == "secrets-tree  "
    long = id_cell("forge-no-branch-protection", 24)
    assert len(long) == 24 and long.endswith("… ")
    assert id_cell("x" * 24, 24).endswith("… ")  # exactly the width: the space would be missing


async def test_card_long_check_id_has_separator(tmp_path: Path) -> None:
    result = sample_result()
    repo = result.repos[0]
    repo.findings = [F("forge-no-branch-protection", "default branch main has no protection")]
    app = make_app(tmp_path, result=result)
    async with app.run_test(size=(150, 45)) as pilot:
        await pilot.pause()
        app.open_detail(repo.path)
        await settle(app, pilot)
        text = "\n".join(lines(app))
        assert "forge-no-branch-protectiondefault" not in text
        row = next(ln for ln in text.splitlines() if "forge-no-branch-protec…" in ln)
        assert "forge-no-branch-protec… default" in row, row[:80]


# ---------------------------------------------------------------- 5. remote repos


async def test_remote_description_uses_width_and_ellipsis(tmp_path: Path) -> None:
    app = make_app(tmp_path, offline=True)
    long = "A very long repository description that has more than fifty characters " * 4
    async with app.run_test(size=(150, 45)) as pilot:
        await pilot.pause()
        await pilot.press("3")
        await settle(app, pilot)
        screen = app.screen
        assert isinstance(screen, RemoteScreen)
        screen.missing = [
            ("github", ForgeRepo("someone/proj", "main", True, description=long)),
            ("github", ForgeRepo("someone/short", "main", False, description="short", fork=True)),
        ]
        screen.render_view()
        await pilot.pause()
        table = screen.query_one(DataTable)
        assert [str(c.label) for c in table.columns.values()] == [
            "hosting",
            "repository",
            "visibility",
            "description",
        ]
        desc = table.get_row_at(0)[3]
        assert len(desc.plain) > 60 and desc.plain.endswith("…")
        assert table.get_row_at(1)[3].plain == "short"
        assert "someone/short · fork" in table.get_row_at(1)[1].plain
        # the description fits the row: the table is not wider than the screen
        assert table.virtual_size.width <= table.size.width


# ---------------------------------------------------------------- 6. settings


async def test_bars_line_up_on_every_screen(tmp_path: Path) -> None:
    """The connection state at the top and `esc back …` at the bottom are in the same place on every screen."""
    app = make_app(tmp_path)
    async with app.run_test(size=(150, 45)) as pilot:
        await pilot.pause()
        seen = {}
        for tab in TABS:
            await pilot.press(BY_ID[f"screen_{tab}"].key)
            await pilot.pause()
            out = lines(app)
            seen[tab] = (len(out[0].rstrip()), len(out[-1].rstrip()))
        assert len(set(seen.values())) == 1, seen


async def test_settings_lists_do_not_scroll_inside_the_page(tmp_path: Path) -> None:
    app = make_app(tmp_path)
    async with app.run_test(size=(150, 45)) as pilot:
        await pilot.pause()
        await pilot.press("4")
        await settle(app, pilot)
        screen = app.screen
        checks = screen.query_one("#checks", SelectionList)
        assert checks.option_count > 20
        assert checks.max_scroll_y == 0  # the whole list in the page, without its own scrollbar
        page = screen.query_one("#settings", VerticalScroll)
        checks.focus()
        await pilot.pause()
        await pilot.press("G")  # to the end of the list: the page scrolls to the selected row
        await pilot.pause()
        assert checks.highlighted == checks.option_count - 1
        line = checks.virtual_region.y + checks.option_count - 1
        assert page.scroll_y <= line < page.scroll_y + page.scrollable_content_region.height


# ---------------------------------------------------------------- 7. help


async def test_help_key_caps_padded_and_bullets_hang(tmp_path: Path) -> None:
    app = make_app(tmp_path)
    async with app.run_test(size=(150, 45)) as pilot:
        await pilot.pause()
        await pilot.press("1", "question_mark")
        await pilot.pause()
        screen = app.screen
        assert isinstance(screen, HelpScreen)
        console = Console(width=60, file=io.StringIO(), color_system="truecolor")
        caps: list[str] = []
        accent = PALETTE.accent.lower()
        for line in console.render_lines(screen._screen(), console.options, pad=False):
            cap = "".join(
                s.text
                for s in line
                if s.style is not None
                and s.style.bgcolor is not None
                and s.style.bgcolor.triplet is not None
                and s.style.bgcolor.triplet.hex == accent
            )
            if cap:
                caps.append(cap)
        assert caps and all(c.startswith(" ") and c.endswith(" ") for c in caps), caps
        console = Console(width=60, record=True, file=io.StringIO())
        console.print(screen._screen())
        text = console.export_text().splitlines()
        bullet = next(i for i, ln in enumerate(text) if ln.startswith("  • "))
        follow = text[bullet + 1]
        assert follow.startswith("    ") and follow.strip(), text[bullet : bullet + 2]


# ---------------------------------------------------------------- 8. hostings


async def test_forges_show_state_from_last_scan(tmp_path: Path) -> None:
    result = sample_result()
    for r in result.repos:
        if r.forge == "github":
            r.forge_info["default_branch"] = "main"
    app = make_app(tmp_path, result=result)
    async with app.run_test(size=(150, 45)) as pilot:
        await pilot.pause()
        await pilot.press("2")
        await pilot.pause()
        screen = app.screen
        assert isinstance(screen, ForgesScreen)
        table = screen.query_one(DataTable)
        github, forgejo = (table.get_row_at(i)[1].plain for i in range(2))
        n = sum(1 for r in result.repos if r.forge == "github")
        assert github.startswith("✓ scan ") and github.endswith(f" · {words.repos(n)}")
        assert forgejo == "not tested (T)"  # the scan read nothing from it
        # an explicit test (T) takes precedence
        screen.reports["github"] = None
        screen.refresh_table()
        assert table.get_row_at(0)[1].plain == "testing…"


async def test_forges_offline_scan_stays_not_tested(tmp_path: Path) -> None:
    result = sample_result()
    result.offline = True
    for r in result.repos:
        r.forge_info["default_branch"] = "main"
    app = make_app(tmp_path, result=result)
    async with app.run_test(size=(150, 45)) as pilot:
        await pilot.pause()
        await pilot.press("2")
        await pilot.pause()
        table = app.screen.query_one(DataTable)
        assert table.get_row_at(0)[1].plain == "not tested (T)"
