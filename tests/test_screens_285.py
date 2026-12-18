"""Ostatní obrazovky (#285): záložky, repo jen na hostingu, úklid, karta, vzdálená repa,
nastavení, nápověda a hostingy."""

from __future__ import annotations

import io
import threading
from pathlib import Path
from typing import Any

import pytest
from rich.console import Console
from textual.containers import VerticalScroll
from textual.widgets import DataTable, Input, SelectionList, Static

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


# ---------------------------------------------------------------- 1. klávesy záložek


def test_tab_list_matches() -> None:
    assert set(TABS) == TAB_SCREENS


@pytest.mark.parametrize("start", TABS)
async def test_every_tab_key_works_from_every_screen(tmp_path: Path, start: str) -> None:
    """Každá klávesa záložky funguje z každé obrazovky hned po otevření (#285: 4 na Exportu)."""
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
    """Export z pole cesty (Enter) vrátí fokus na formát: další `4` otevře Nastavení,
    ne že se připíše do cesty."""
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


# ---------------------------------------------------------------- 2. repo jen na hostingu


def _hosting_only() -> tuple[ScanResult, RepoResult]:
    result = sample_result()
    repo = result.repos[0]
    assert any(f.fixable for f in repo.findings)
    repo.hosting_only = True
    return result, repo


def test_hosting_only_preview_offers_clone() -> None:
    _result, repo = _hosting_only()
    text = preview_text(repo, 150, PALETTE, key_of=lambda a: BY_ID[a].key).plain
    assert "naklonovat (vzdálená repa)" in text
    assert text.count("léčba opraví sama") == text.count("po klonu léčba opraví sama")
    assert "odeslání:" not in text
    assert "po klonu léčba opraví sama: 3 nálezy" in text
    # obyčejné repo dál nabízí léčbu
    repo.hosting_only = False
    plain = preview_text(repo, 150, PALETTE, key_of=lambda a: BY_ID[a].key).plain
    assert "léčba opraví sama: 3 nálezy" in plain and "naklonovat" not in plain


def test_hosting_only_progress_starts_with_clone() -> None:
    steps = repo_progress(None, hosting_only=True)
    assert [(s.label, s.state) for s in steps] == [
        ("sken", "done"),
        ("klon", "current"),
        ("léčba", "todo"),
    ]
    normal = repo_progress(None)
    assert [s.state for s in normal][:2] == ["done", "current"] and normal[1].label == "léčba"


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
        assert "naklonovat (vzdálená repa)" in text
        assert "● klon" in text and "● léčba" not in text
        assert "léčba (3 opravy)" not in text


# ---------------------------------------------------------------- 3. úklid


async def test_cleanup_progress_header_and_session_cache(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from repo_doctor.tui.screens import cleanup as cleanup_screen

    repos = []
    for name in ("alfa", "beta", "gama"):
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
        await wait_until(pilot, lambda: calls, "první repo se prochází")
        await pilot.pause()
        screen = app.screen
        assert isinstance(screen, CleanupScreen)
        # hlavička tabulky je vidět hned a průběh říká, kolik rep je hotových a které běží
        assert len(screen.query_one(DataTable).columns) == 5
        summary = str(screen.query_one("#cleanup-summary", Static).render())
        assert "Počítám velikosti… 0/3 · alfa" in summary
        assert "složka" in screen_text(app)
        gate.set()
        await settle(app, pilot)
        assert screen.loaded and len(calls) == 3
        # návrat na obrazovku nepočítá znovu
        await pilot.press("escape", "6")
        await settle(app, pilot)
        again = app.screen
        assert isinstance(again, CleanupScreen) and again is not screen
        assert again.loaded and len(calls) == 3
        # výslovné načtení znovu (ctrl+r) ano
        await pilot.press("ctrl+r")
        await settle(app, pilot)
        assert len(calls) == 6
        # nový sken výsledek zahodí
        app._results_changed(None)
        assert app.cleanup_cache is None


# ---------------------------------------------------------------- 4. karta repa: id kontroly


def test_long_check_id_never_glues_to_message() -> None:
    assert id_cell("secrets-tree", 14) == "secrets-tree  "
    long = id_cell("forge-no-branch-protection", 24)
    assert len(long) == 24 and long.endswith("… ")
    assert id_cell("x" * 24, 24).endswith("… ")  # přesně na šířku: mezera by chyběla


async def test_card_long_check_id_has_separator(tmp_path: Path) -> None:
    result = sample_result()
    repo = result.repos[0]
    repo.findings = [F("forge-no-branch-protection", "default branch main nemá ochranu")]
    app = make_app(tmp_path, result=result)
    async with app.run_test(size=(150, 45)) as pilot:
        await pilot.pause()
        app.open_detail(repo.path)
        await settle(app, pilot)
        text = "\n".join(lines(app))
        assert "forge-no-branch-protectiondefault" not in text
        row = next(ln for ln in text.splitlines() if "branch main" in ln)
        assert "forge-no-branch-protec… default" in row, row[:80]


# ---------------------------------------------------------------- 5. vzdálená repa


async def test_remote_description_uses_width_and_ellipsis(tmp_path: Path) -> None:
    app = make_app(tmp_path, offline=True)
    long = "Velmi dlouhý popis repozitáře, který má víc než padesát znaků " * 4
    async with app.run_test(size=(150, 45)) as pilot:
        await pilot.pause()
        await pilot.press("3")
        await settle(app, pilot)
        screen = app.screen
        assert isinstance(screen, RemoteScreen)
        screen.missing = [
            ("github", ForgeRepo("nekdo/proj", "main", True, description=long)),
            ("github", ForgeRepo("nekdo/kratky", "main", False, description="krátký", fork=True)),
        ]
        screen.render_view()
        await pilot.pause()
        table = screen.query_one(DataTable)
        assert [str(c.label) for c in table.columns.values()] == [
            "hosting",
            "repozitář",
            "viditelnost",
            "popis",
        ]
        desc = table.get_row_at(0)[3]
        assert len(desc.plain) > 60 and desc.plain.endswith("…")
        assert table.get_row_at(1)[3].plain == "krátký"
        assert "nekdo/kratky · fork" in table.get_row_at(1)[1].plain
        # popis se vejde do řádku: tabulka není širší než obrazovka
        assert table.virtual_size.width <= table.size.width


# ---------------------------------------------------------------- 6. nastavení


async def test_bars_line_up_on_every_screen(tmp_path: Path) -> None:
    """Stav připojení nahoře a `esc zpět …` dole jsou na všech obrazovkách na stejném místě."""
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
        assert checks.max_scroll_y == 0  # celý seznam ve stránce, bez vlastního posuvníku
        page = screen.query_one("#settings", VerticalScroll)
        checks.focus()
        await pilot.pause()
        await pilot.press("G")  # na konec seznamu: stránka se posune k vybranému řádku
        await pilot.pause()
        assert checks.highlighted == checks.option_count - 1
        line = checks.virtual_region.y + checks.option_count - 1
        assert page.scroll_y <= line < page.scroll_y + page.scrollable_content_region.height


# ---------------------------------------------------------------- 7. nápověda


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


# ---------------------------------------------------------------- 8. hostingy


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
        assert github.startswith("✓ sken ") and github.endswith(f" · {n} rep")
        assert forgejo == "neotestováno (T)"  # sken z něj nic nečetl
        # explicitní test (T) má přednost
        screen.reports["github"] = None
        screen.refresh_table()
        assert table.get_row_at(0)[1].plain == "testuji…"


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
        assert table.get_row_at(0)[1].plain == "neotestováno (T)"
