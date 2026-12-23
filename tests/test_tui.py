from __future__ import annotations

import asyncio
import json
import re
from pathlib import Path
from typing import Any

import pytest
import respx
from textual.widgets import Tree

from repo_doctor.config import ConfigStore
from repo_doctor.tui.app import RepoDoctorApp
from repo_doctor.tui.screens.dashboard import DashboardScreen, TriageList
from repo_doctor.tui.screens.detail import DetailScreen
from repo_doctor.tui.screens.dialogs import AllowReasonDialog, ConfirmDialog, InputDialog
from repo_doctor.tui.screens.export import ExportScreen
from repo_doctor.tui.screens.fix import FixScreen
from repo_doctor.tui.screens.folders import FoldersScreen
from repo_doctor.tui.screens.forges import ForgesScreen
from repo_doctor.tui.screens.forms import RootDialog
from repo_doctor.tui.screens.help import HelpScreen
from repo_doctor.tui.screens.remote import RemoteScreen
from repo_doctor.tui.screens.settings import SettingsScreen
from repo_doctor.tui.screens.wizard import WizardScreen
from repo_doctor.tui.theme import PALETTE, THEME_NAME
from tests import factory as fx
from tests.sample import sample_result
from tests.tui_helpers import CONFIG, fake_factory, make_app, screen_text, settle, wait_until


def dash(app: RepoDoctorApp) -> DashboardScreen:
    assert isinstance(app.screen, DashboardScreen)
    return app.screen


async def test_dashboard_navigation(tmp_path: Path) -> None:
    app = make_app(tmp_path)
    async with app.run_test(size=(100, 31)) as pilot:
        await pilot.pause()
        d = dash(app)
        first = app.selected_path
        assert first is not None and first.endswith("infra-notes")
        await pilot.press("j")
        assert app.selected_path != first
        await pilot.press("k")
        assert app.selected_path == first
        await pilot.press("G")
        await pilot.press("g")
        await pilot.press("ctrl+d", "ctrl+u")
        await pilot.press("g", "j")
        await pilot.press("enter")
        assert isinstance(app.screen, DetailScreen)
        await pilot.press("escape")
        assert isinstance(app.screen, DashboardScreen)
        # all repos are visible; z collapses the selected repo's group, a second z expands it
        all_repos = len(d.visible_repos())
        await pilot.press("G")
        await pilot.press("z")
        assert len(d.visible_repos()) < all_repos
        await pilot.press("z")
        assert len(d.visible_repos()) == all_repos
        text = screen_text(app)
        assert "HIGH" in text and "MED" in text and "NO PULSE" not in text


async def test_dashboard_sort_filter_group(tmp_path: Path) -> None:
    app = make_app(tmp_path)
    async with app.run_test(size=(120, 40)) as pilot:
        await pilot.pause()
        d = dash(app)
        await pilot.press("S")
        assert d.state.sort == "name"
        await pilot.press("s")
        assert d.state.reverse
        await pilot.press("alt+1")
        assert all(any(f.severity.value == "high" for f in r.findings) for r in d.visible_repos())
        await pilot.press("alt+1")
        assert d.state.filters.min_severity is None
        await pilot.press("alt+2", "alt+3")
        assert (
            d.state.filters.min_severity is not None and d.state.filters.min_severity.value == "low"
        )
        await pilot.press("alt+3")
        # ESC 1 from a Linux terminal arrives from Textual as ¡
        await pilot.press("inverted_exclamation_mark")
        assert d.state.filters.min_severity is not None
        await pilot.press("inverted_exclamation_mark")
        assert d.state.filters.min_severity is None
        await pilot.press("P")
        assert d.state.filters.problems_only
        await pilot.press("P")
        await pilot.press("alt+g")
        assert d.state.group_by == "root"
        await pilot.press("alt+g")
        assert d.state.group_by == "forge"
        await pilot.press("alt+g")
        assert d.state.group_by == "remote"
        await pilot.press("alt+g")
        assert d.state.group_by == "triage"
        await pilot.press("b")  # left panel toggle removed (#89)
        assert d.query_one("#sidebar").display


async def test_sidebar_filters(tmp_path: Path) -> None:
    app = make_app(tmp_path)
    async with app.run_test(size=(120, 40)) as pilot:
        await pilot.pause()
        d = dash(app)
        await pilot.press("tab")  # focus on the left panel
        sidebar = d.query_one("#sidebar")
        assert app.focused is sidebar
        for oid in (
            "root:~/git-archive",
            "forge:forgejo",
            "f:sev:high",
            "f:category",
            "f:problems",
            "f:group",
        ):
            ids = [o.id for o in sidebar.options]  # type: ignore[attr-defined]
            sidebar.highlighted = ids.index(oid)  # type: ignore[attr-defined]
            await pilot.press("enter")
        f = d.state.filters
        assert (
            f.root == "~/git-archive"
            and f.forge == "forgejo"
            and f.problems_only
            and f.min_severity
            and f.category
        )
        assert d.state.group_by == "root"
        assert all(r.root == "~/git-archive" and r.forge == "forgejo" for r in d.visible_repos())


async def test_category_filter_shows_key_and_state(tmp_path: Path) -> None:
    """#260: the "category" row in the FILTER block has a key and a checkbox like the other filters."""
    from repo_doctor.models import Category

    app = make_app(tmp_path)
    async with app.run_test(size=(120, 40)) as pilot:
        await pilot.pause()
        d = dash(app)
        sidebar = d.query_one("#sidebar")

        def row() -> str:
            ids = [o.id for o in sidebar.options]  # type: ignore[attr-defined]
            option = sidebar.options[ids.index("f:category")]  # type: ignore[attr-defined]
            return str(option.prompt)

        assert row().startswith("□ category ") and row().endswith("  alt+4")
        await pilot.press("alt+4")
        first = next(iter(Category))
        assert d.state.filters.category is first
        assert row().startswith(f"■ {first.label} ") and row().endswith("  alt+4")
        for _ in Category:  # cycle back to "all"
            await pilot.press("cent_sign")  # ESC 4 from a Linux terminal
        assert d.state.filters.category is None
        assert row().startswith("□ category ")


async def test_search(tmp_path: Path) -> None:
    app = make_app(tmp_path)
    async with app.run_test(size=(100, 31)) as pilot:
        await pilot.pause()
        d = dash(app)
        d.state.collapsed.clear()
        await pilot.press("slash")
        for ch in "tailscale":
            await pilot.press(ch)
        await pilot.pause()
        assert [r.name for r in d.visible_repos()] == ["infra-notes"]
        await pilot.press("enter")
        assert isinstance(app.focused, TriageList)
        await pilot.press("escape")
        assert d.state.filters.query == ""
        assert len(d.visible_repos()) > 1
        # searching from another screen returns to the dashboard
        await pilot.press("1")
        assert isinstance(app.screen, FoldersScreen)
        await pilot.press("slash")
        assert isinstance(app.screen, DashboardScreen)


async def test_screen_switching_and_help(tmp_path: Path) -> None:
    app = make_app(tmp_path)
    async with app.run_test(size=(100, 31)) as pilot:
        await pilot.pause()
        for key, cls in [
            ("1", FoldersScreen),
            ("2", ForgesScreen),
            ("4", SettingsScreen),
            ("5", ExportScreen),
            ("enter", DetailScreen),
        ]:
            await pilot.press(key)
            await pilot.pause()
            assert isinstance(app.screen, cls), key
            if cls is not DetailScreen:
                await pilot.press("escape")
        await pilot.press("escape")
        assert isinstance(app.screen, DashboardScreen)
        await pilot.press("question_mark")
        await pilot.pause()
        assert isinstance(app.screen, HelpScreen)
        assert "DASHBOARD (TRIAGE)" in screen_text(app)
        await pilot.press("j", "k", "escape")
        assert isinstance(app.screen, DashboardScreen)
        await pilot.press("t")  # theme toggle removed (#89): the key does nothing
        assert app.theme == THEME_NAME
        await pilot.press("O")
        assert app.offline
        await pilot.press("q")  # on the dashboard it only shows a hint, it does not quit
        await pilot.pause()
        assert isinstance(app.screen, DashboardScreen)
        await pilot.press("ctrl+q")
    assert app.return_code == 0


async def test_detail_actions(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    opened: list[str] = []
    copied: list[str] = []

    def fake_open(url: str) -> bool:
        opened.append(url)
        return True

    def fake_copy(text: str) -> bool:
        copied.append(text)
        return True

    monkeypatch.setattr("repo_doctor.tui.screens.detail.open_url", fake_open)
    monkeypatch.setattr("repo_doctor.tui.screens.detail.wl_copy", fake_copy)
    app = make_app(tmp_path)
    async with app.run_test(size=(100, 31)) as pilot:
        await pilot.pause()
        await pilot.press("enter")
        detail = app.screen
        assert isinstance(detail, DetailScreen)
        text = screen_text(app)
        assert "DIAGNOSIS" in text and "WHY IT MATTERS" in text
        assert "AKIA…(20 characters)" in text or "public-sensitive" in text
        await pilot.press("j", "j")
        await pilot.press("w", "y")
        assert opened == ["https://github.example/someone/infra-notes"]
        assert copied and copied[0].endswith("infra-notes")
        before = len(detail.repo.findings)  # type: ignore[union-attr]
        await pilot.press("a")
        assert isinstance(app.screen, AllowReasonDialog)
        await pilot.press("v")  # custom reason as text (#257)
        assert isinstance(app.screen, InputDialog)
        await pilot.press("enter")  # an empty reason is not accepted
        assert isinstance(app.screen, InputDialog)
        for ch in "fixture":
            await pilot.press(ch)
        await pilot.press("enter")
        await pilot.pause()
        assert len(detail.repo.findings) == before - 1  # type: ignore[union-attr]
        assert app.config.allowlist[0].reason == "fixture"
        assert "fixture" in app.store.path.read_text()
        await pilot.press("o")  # the file from history does not exist – only a warning, no crash
        await pilot.press("f")
        await pilot.pause()
        assert isinstance(app.screen, FixScreen)


async def test_detail_keeps_selected_finding_on_rerender(tmp_path: Path) -> None:
    """After the editor closes (Resize) the selected finding stays selected, not the first one (#127)."""
    app = make_app(tmp_path)
    async with app.run_test(size=(100, 31)) as pilot:
        await pilot.pause()
        await pilot.press("enter")
        detail = app.screen
        assert isinstance(detail, DetailScreen)
        await pilot.press("j", "j")
        chosen = detail.current
        assert chosen is not None
        name = detail.repo.name  # type: ignore[union-attr]
        detail.render_all()
        await pilot.pause()
        assert detail.current is not None
        assert detail.current.fingerprint(name) == chosen.fingerprint(name)
        # #135: the visible tree cursor must stay on the same finding, not jump to the first row
        node = detail.query_one(Tree).cursor_node
        assert node is not None and node.data is not None
        assert node.data.fingerprint(name) == chosen.fingerprint(name)


async def test_detail_without_fixable(tmp_path: Path) -> None:
    result = sample_result()
    app = make_app(tmp_path, result=result)
    async with app.run_test(size=(100, 31)) as pilot:
        await pilot.pause()
        app.open_detail(next(r.path for r in result.repos if r.name == "notes"))
        await pilot.pause()
        await pilot.press("f")
        assert isinstance(app.screen, DetailScreen)


async def test_progressive_scan_and_cancel(tmp_path: Path) -> None:
    repos = sample_result().repos
    app = make_app(
        tmp_path,
        result=sample_result().model_copy(update={"repos": []}),
        scanner_factory=fake_factory(repos, 0.2),
    )
    async with app.run_test(size=(100, 31)) as pilot:
        await pilot.pause()
        await pilot.press("R")
        await wait_until(pilot, lambda: len(app.result.repos) > 0, "first finished repo")
        partial = len(app.result.repos)
        assert 0 < partial < len(repos)
        assert "scan" in screen_text(app)
        await pilot.press("R")  # a second scan while one is running is refused
        await pilot.press("x")
        await wait_until(pilot, lambda: not app.scanning, "scan cancelled")
        assert len(app.result.repos) < len(repos)
        await pilot.press("x")  # nothing is running


async def test_cancel_hint_only_while_scanning(tmp_path: Path) -> None:
    repos = sample_result().repos[:4]
    hold = (
        asyncio.Event()
    )  # the scan runs until the test releases it (a fixed pause was not enough under load)
    app = make_app(
        tmp_path,
        result=sample_result().model_copy(update={"repos": []}),
        scanner_factory=fake_factory(repos, 0.01, hold),
    )
    async with app.run_test(size=(100, 31)) as pilot:
        await pilot.pause()
        assert "cancels the scan" not in screen_text(app)
        await pilot.press("R")
        await wait_until(pilot, lambda: app.scanning, "scan running")
        await wait_until(pilot, lambda: "cancels the scan" in screen_text(app), "cancel hint")
        hold.set()
        await wait_until(pilot, lambda: not app.scanning, "scan finished")
        # the last redraw comes after the worker really finishes (on_worker_state_changed)
        await wait_until(
            pilot, lambda: "cancels the scan" not in screen_text(app), "hint disappears"
        )


async def test_full_scan_updates_and_saves(tmp_path: Path) -> None:
    repos = sample_result().repos[:4]
    app = make_app(tmp_path, result=sample_result(), scanner_factory=fake_factory(repos, 0.01))
    async with app.run_test(size=(100, 31)) as pilot:
        await pilot.pause()
        app.start_scan()
        await settle(app, pilot)
        assert len(app.result.repos) == 4
        from repo_doctor import paths

        assert paths.last_scan_file().exists()
        # scan of one repo
        await pilot.press("r")
        await app.workers.wait_for_complete()


async def test_auto_scan_with_real_scanner(tmp_path: Path) -> None:
    root = tmp_path / "repos"
    fx.healthy_python_repo(root / "ok")
    leak = fx.RepoBuilder.create(root / "leak")
    leak.write("app.py", f'k = "{fx.fake_aws_key()}"\n').commit()
    cfg = f'[[roots]]\npath = "{root}"\n'
    app = make_app(
        tmp_path,
        config=cfg,
        result=sample_result().model_copy(update={"repos": []}),
        auto_scan=True,
        offline=True,
    )
    app.config.ui.scan_on_start = True
    async with app.run_test(size=(100, 31)) as pilot:
        await settle(app, pilot)
        assert {r.name for r in app.result.repos} == {"ok", "leak"}
        text = screen_text(app)
        assert fx.fake_aws_key() not in text


async def test_no_roots_warning(tmp_path: Path) -> None:
    app = make_app(tmp_path, config="")
    async with app.run_test(size=(100, 31)) as pilot:
        await pilot.pause()
        await pilot.press("R")
        assert not app.scanning


def _messy(tmp: Path) -> Path:
    rb = fx.RepoBuilder.create(tmp / "infra-notes")
    rb.write(".gitignore", "node_modules/\ndist/\n").write("main.py", "print(1)\n").write(
        "util.py", "x=1\n"
    )
    rb.write("pyproject.toml", "[project]\nname='x'\n").commit()
    return rb.path


def _result_for(path: Path) -> Any:
    result = sample_result()
    result.repos[0].path = str(path)
    return result


async def test_fix_cancel_then_apply(tmp_path: Path) -> None:
    repo = _messy(tmp_path)
    before = fx.RepoBuilder(repo).snapshot()
    app = make_app(tmp_path, result=_result_for(repo))
    async with app.run_test(size=(100, 31)) as pilot:
        await pilot.pause()
        await pilot.press("f")
        await settle(app, pilot)
        fix = app.screen
        assert isinstance(fix, FixScreen)
        assert [p.check_id for p in fix.patches] == [
            "gitignore-incomplete",
            "license-missing",
            "precommit-missing",
        ]
        text = screen_text(app)
        assert "PREVIEW · " in text and "repo-doctor/fixes-2026-09-30" in text
        await pilot.press("j", "k")
        await pilot.press("space")  # unchecks gitignore
        await pilot.press("A")  # all
        await pilot.press("A")  # none
        await pilot.press("enter")  # nothing selected → only a warning
        assert isinstance(app.screen, FixScreen)
        await pilot.press("A")
        await pilot.press("enter")
        assert isinstance(app.screen, ConfirmDialog)
        assert app.focused is not None and app.focused.id == "cancel"  # default choice = Cancel
        await pilot.press("enter")
        await pilot.pause()
        assert isinstance(app.screen, FixScreen)
        assert fx.RepoBuilder(repo).snapshot() == before  # nothing changed after cancelling
        await pilot.press("enter")
        await pilot.press("tab")
        assert app.focused is not None and app.focused.id == "ok"
        await pilot.press("enter")
        await settle(app, pilot)
        from repo_doctor.tui.screens.publish import PublishScreen

        # after the treatment straight to Publishing fixes, not the dashboard where `p` means a filter (#199)
        assert isinstance(app.screen, PublishScreen)
    after = fx.RepoBuilder(repo).snapshot()
    assert "refs/heads/repo-doctor/fixes-2026-09-30" in after["refs"]
    for key in ("head", "status", "index", "files"):
        assert after[key] == before[key]
    log = fx.git(repo, "log", "--format=%s", "repo-doctor/fixes-2026-09-30")
    assert log.count("chore(repo-doctor)") == 3


async def test_fix_refuses_dirty(tmp_path: Path) -> None:
    repo = _messy(tmp_path)
    (repo / "main.py").write_text("changed\n")
    app = make_app(tmp_path, result=_result_for(repo))
    async with app.run_test(size=(100, 31)) as pilot:
        await pilot.pause()
        await pilot.press("f")
        await settle(app, pilot)
        assert "uncommitted" in screen_text(app)
        await pilot.press("enter")
        assert isinstance(app.screen, FixScreen)
    assert "repo-doctor/fixes" not in fx.git(repo, "branch")


async def test_export(tmp_path: Path) -> None:
    app = make_app(tmp_path)
    fx.register = None  # type: ignore[attr-defined]
    target = tmp_path / "out" / "report.json"
    async with app.run_test(size=(100, 31)) as pilot:
        await pilot.pause()
        await pilot.press("5")
        screen = app.screen
        assert isinstance(screen, ExportScreen)
        await pilot.press("down", "space")  # JSON
        await pilot.pause()
        assert screen.fmt == "json"
        path_input = screen.query_one("#path")
        path_input.value = str(target)  # type: ignore[attr-defined]
        await pilot.press("e")
        await pilot.pause()
    data = json.loads(target.read_text())
    assert data["schema_version"] == 3
    assert "AKIA…(20 characters)" in target.read_text()


async def test_root_dialog_ignores_stale_depth_probe(tmp_path: Path) -> None:
    """A late result for a half-typed path must not overwrite the depth suggestion for the full path."""
    app = make_app(tmp_path)
    async with app.run_test(size=(100, 31)) as pilot:
        await pilot.pause()
        await pilot.press("1")
        await pilot.press("n")
        await pilot.pause()
        dialog = app.screen
        assert isinstance(dialog, RootDialog)
        dialog.query_one("#path").value = str(tmp_path / "full")  # type: ignore[attr-defined]
        depth = dialog.query_one("#depth")
        dialog._probed(str(tmp_path / "full"), "done", 1, 2)
        assert depth.value == "1"  # type: ignore[attr-defined]
        dialog._probed(str(tmp_path), "late", 5, 9)  # result for a shorter path
        assert depth.value == "1"  # type: ignore[attr-defined]


async def test_folders_crud(tmp_path: Path) -> None:
    newdir = tmp_path / "new-repos"
    fx.RepoBuilder.create(newdir / "a")
    app = make_app(tmp_path)
    async with app.run_test(size=(100, 31)) as pilot:
        await pilot.pause()
        await pilot.press("1")
        await pilot.press("n")
        for ch in str(newdir):
            await pilot.press(ch)
        await pilot.pause(0.2)
        await pilot.press("enter")
        await settle(app, pilot)
        assert str(newdir) in app.store.path.read_text()
        assert (
            app.config.roots[-1].depth == 1
        )  # the depth suggestion was filled into the field (#28)
        assert "# test configuration" in app.store.path.read_text()  # comments were kept
        table = app.screen.query_one("#roots")
        table.move_cursor(row=3)  # type: ignore[attr-defined]
        await pilot.press("space")
        assert not app.config.roots[3].enabled
        await pilot.press("e")
        await pilot.pause()
        depth = app.screen.query_one("#depth")
        depth.value = "5"  # type: ignore[attr-defined]
        await pilot.press("ctrl+s")
        await pilot.pause()
        assert app.config.roots[3].depth == 5
        await pilot.press("d")
        assert isinstance(app.screen, ConfirmDialog)
        await pilot.press("enter")  # Cancel
        assert len(app.config.roots) == 4
        await pilot.press("d", "tab", "enter")
        await pilot.pause()
        assert len(app.config.roots) == 3
        # a nonexistent path is not saved
        await pilot.press("n")
        for ch in "/nonexistent/xyz":
            await pilot.press(ch)
        await pilot.press("enter")
        assert "does not exist" in screen_text(app)
        await pilot.press("escape")
        assert len(app.config.roots) == 3


@respx.mock
async def test_forges_crud_and_test(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    token = "ghp_" + "Q" * 36
    monkeypatch.setenv("GH_TUI_TOKEN", token)
    respx.get("https://api.github.com/user").respond(json={"login": "someone"})
    respx.get("https://api.github.com/user/repos").respond(json=[{"full_name": "someone/a"}])
    app = make_app(tmp_path, config="")
    async with app.run_test(size=(120, 40)) as pilot:
        await pilot.pause()
        await pilot.press("2")
        await pilot.press("n")
        await pilot.pause()
        dialog = app.screen
        dialog.query_one("#name").value = "gh"  # type: ignore[attr-defined]
        dialog.query_one("#source").value = "env"  # type: ignore[attr-defined]
        await pilot.pause()
        dialog.query_one("#token_env").value = "GH_TUI_TOKEN"  # type: ignore[attr-defined]
        await pilot.press("ctrl+s")
        await pilot.pause()
        assert app.config.forges[0].token_env == "GH_TUI_TOKEN"
        assert token not in app.store.path.read_text()
        await pilot.press("T")
        await settle(app, pilot)
        text = screen_text(app)
        assert "✓ someone" in text
        assert token not in text
        # a duplicate name is refused
        await pilot.press("n")
        await pilot.pause()
        app.screen.query_one("#name").value = "gh"  # type: ignore[attr-defined]
        await pilot.press("ctrl+s")
        assert "already exists" in screen_text(app)
        await pilot.press("escape")
        await pilot.press("e")
        await pilot.pause()
        app.screen.query_one("#verify").value = False  # type: ignore[attr-defined]
        await pilot.pause()
        assert "TLS verification is off" in screen_text(app)
        await pilot.press("ctrl+s")
        await pilot.pause()
        assert "⚠ off" in screen_text(app)
        await pilot.press("d", "tab", "enter")
        await pilot.pause()
        assert app.config.forges == []


async def test_forge_dialog_keyring(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    stored: dict[str, str] = {}
    monkeypatch.setattr(
        "repo_doctor.forges.tokens.store_in_keyring", lambda n, v: stored.__setitem__(n, v)
    )
    app = make_app(tmp_path, config="")
    secret = "tok-" + "k" * 30
    async with app.run_test(size=(120, 40)) as pilot:
        await pilot.pause()
        await pilot.press("2", "n")
        await pilot.pause()
        app.screen.query_one("#type").value = "forgejo"  # type: ignore[attr-defined]
        app.screen.query_one("#url").value = "https://git.home.ts.net:3000"  # type: ignore[attr-defined]
        app.screen.query_one("#token").value = secret  # type: ignore[attr-defined]
        await pilot.pause()
        assert secret not in screen_text(app)  # password field
        await pilot.press("ctrl+s")
        await pilot.pause()
        assert stored == {"forgejo": secret}
        assert secret not in app.store.path.read_text()
        assert app.config.forges[0].token_source == "keyring"


async def test_forge_dialog_file_without_keyring(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A server without a keyring: a token entered in the TUI ends up in a 0600 file and the source switches to file."""
    from repo_doctor.forges import tokens

    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "xdg"))

    def broken(name: str, value: str) -> None:
        raise tokens.TokenError("keyring is not available")

    monkeypatch.setattr("repo_doctor.forges.tokens.store_in_keyring", broken)
    app = make_app(tmp_path, config="")
    secret = "tok-" + "f" * 30
    async with app.run_test(size=(120, 40)) as pilot:
        await pilot.pause()
        await pilot.press("2", "n")
        await pilot.pause()
        app.screen.query_one("#type").value = "forgejo"  # type: ignore[attr-defined]
        app.screen.query_one("#url").value = "https://git.home.ts.net:3000"  # type: ignore[attr-defined]
        app.screen.query_one("#token").value = secret  # type: ignore[attr-defined]
        await pilot.press("ctrl+s")
        await pilot.pause()
        assert app.config.forges[0].token_source == "file"
        assert secret not in app.store.path.read_text()
    path = tokens.token_file_path("forgejo")
    assert path.read_text().strip() == secret
    assert path.stat().st_mode & 0o777 == 0o600
    assert tokens.resolve_token(app.config.forges[0]).reveal() == secret  # type: ignore[union-attr]


async def test_wizard_first_run(tmp_path: Path) -> None:
    root = tmp_path / "my-repos"
    fx.RepoBuilder.create(root / "g" / "r1")
    repos = sample_result().repos[:2]
    app = make_app(tmp_path, config=None, scanner_factory=fake_factory(repos, 0.01))
    async with app.run_test(size=(100, 31)) as pilot:
        await pilot.pause()
        assert isinstance(app.screen, WizardScreen)
        await pilot.press("ctrl+s")
        assert "at least one" in screen_text(app)
        for ch in str(root):
            await pilot.press(ch)
        await pilot.press("enter")
        await settle(app, pilot)
        assert app.screen.query_one("#depth").value == "2"  # type: ignore[attr-defined]
        await pilot.press("ctrl+s")
        await wait_until(pilot, lambda: isinstance(app.screen, DashboardScreen), "dashboard")
        await app.workers.wait_for_complete()
    cfg = ConfigStore(tmp_path / "config.toml").load()
    assert cfg.roots[0].path == str(root) and cfg.roots[0].depth == 2


async def test_wizard_skip(tmp_path: Path) -> None:
    app = make_app(tmp_path, config=None)
    async with app.run_test(size=(100, 31)) as pilot:
        await pilot.pause()
        assert isinstance(app.screen, WizardScreen)
        await pilot.press("escape")
        assert isinstance(app.screen, DashboardScreen)
    assert (tmp_path / "config.toml").exists()


async def test_keymap_remap(tmp_path: Path) -> None:
    repos = sample_result().repos[:1]
    app = make_app(
        tmp_path,
        config='[keys]\nscan_all = "F5"\nhelp = "F1"\n',
        scanner_factory=fake_factory(repos, 0.01),
        roots_override=[str(tmp_path)],
    )
    async with app.run_test(size=(100, 31)) as pilot:
        await pilot.pause()
        await pilot.press("f1")
        assert isinstance(app.screen, HelpScreen)
        assert "f5" in screen_text(app)
        await pilot.press("escape")
        await pilot.press("f5")
        await pilot.pause()
        assert app.scan_worker is not None
        await app.workers.wait_for_complete()


async def test_keymap_invalid_falls_back(tmp_path: Path) -> None:
    app = make_app(tmp_path, config='[keys]\nscan_all = "j"\n')
    async with app.run_test(size=(100, 31)) as pilot:
        await pilot.pause()
        assert app.keymap_error and "conflict" in app.keymap_error


async def test_invalid_config_shows_error(tmp_path: Path) -> None:
    app = make_app(tmp_path, config='[[forges]]\nname="x"\ntype="github"\ntoken="plain"\n')
    async with app.run_test(size=(100, 31)) as pilot:
        await pilot.pause()
        assert app.config_error and "plain text" in app.config_error
        assert isinstance(app.screen, DashboardScreen)


async def test_command_palette_open_repo(tmp_path: Path) -> None:
    app = make_app(tmp_path)
    async with app.run_test(size=(100, 31)) as pilot:
        await pilot.pause()
        await pilot.press("ctrl+p")
        await pilot.pause()
        for ch in "Open repo: blog":
            await pilot.press(ch if ch != " " else "space")
        await pilot.pause(0.5)
        await pilot.press("enter")
        await wait_until(pilot, lambda: isinstance(app.screen, DetailScreen), "repo card")
        assert isinstance(app.screen, DetailScreen)
        assert app.screen.path.endswith("blog")


async def test_command_palette_has_no_theme(tmp_path: Path) -> None:
    """Another Textual theme does not know repo-doctor's variables and the app would crash – it is not in the palette."""
    app = make_app(tmp_path)
    async with app.run_test(size=(100, 31)) as pilot:
        await pilot.pause()
        titles = [c.title for c in app.get_system_commands(app.screen)]
        assert "Theme" not in titles
        assert "Quit" in titles


async def test_settings_focus_restyles_few_nodes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """#126: a focus change in Settings must not restyle the whole screen (stutter, high CPU)."""
    from textual.css.stylesheet import Stylesheet

    app = make_app(tmp_path)
    async with app.run_test(size=(100, 40)) as pilot:
        await pilot.pause()
        await pilot.press("4")
        await pilot.pause()
        applied = 0
        original = Stylesheet.apply

        def counting(self: Stylesheet, *args: Any, **kwargs: Any) -> Any:
            nonlocal applied
            applied += 1
            return original(self, *args, **kwargs)

        monkeypatch.setattr(Stylesheet, "apply", counting)
        for _ in range(10):
            await pilot.press("tab")
            await pilot.pause()
        assert applied < 500, applied


async def test_settings(tmp_path: Path) -> None:
    app = make_app(
        tmp_path,
        config='[[allowlist]]\nhash = "0123456789abcdef"\nreason = "x"\ncheck = "stashes"\n',
    )
    async with app.run_test(size=(100, 40)) as pilot:
        await pilot.pause()
        await pilot.press("4")
        await pilot.pause()
        screen = app.screen
        screen.query_one("#limit-stash_days").value = "7"  # type: ignore[attr-defined]
        await pilot.pause()
        assert app.config.limits.stash_days == 7
        screen.query_one("#limit-stash_days").value = "abc"  # type: ignore[attr-defined]
        await pilot.pause()
        assert app.config.limits.stash_days == 7
        assert "whole number" in str(screen.query_one("#settings-error").render())
        screen.query_one("#limit-large_file_mb").value = "2.5"  # type: ignore[attr-defined]
        screen.query_one("#editor").value = "nvim"  # type: ignore[attr-defined]
        screen.query_one("#ignore_paths").value = "vendor/**, docs/**"  # type: ignore[attr-defined]
        screen.query_one("#templates_dir").value = "~/tpl"  # type: ignore[attr-defined]
        screen.query_one("#scan_on_start").value = "on"  # type: ignore[attr-defined]
        screen.query_one("#fail_on").value = "medium"  # type: ignore[attr-defined]
        screen.query_one("#license").value = "ISC"  # type: ignore[attr-defined]
        await pilot.pause()
        checks = screen.query_one("#checks")
        checks.deselect("stashes")  # type: ignore[attr-defined]
        await pilot.pause()
        await pilot.press("d")  # focus is not on the allowlist → nothing is deleted
        await pilot.pause()
        assert len(app.config.allowlist) == 1
        table = screen.query_one("#allowlist")
        table.focus()
        await pilot.press("d")
        await pilot.pause()
        assert isinstance(app.screen, ConfirmDialog)
        await pilot.press("enter")  # Cancel
        assert len(app.config.allowlist) == 1
        await pilot.press("d", "tab", "enter")
        await pilot.pause()
    cfg = ConfigStore(tmp_path / "config.toml").load()
    assert cfg.limits.large_file_mb == 2.5 and cfg.ui.editor == "nvim"
    assert cfg.ui.scan_on_start
    assert cfg.ignore_paths == ["vendor/**", "docs/**"] and cfg.templates_dir == "~/tpl"
    assert cfg.checks.fail_on.value == "medium" and cfg.license == "ISC"
    assert cfg.checks.disabled == ["stashes"]
    assert cfg.allowlist == []


async def test_settings_allowlist_rows_visible(tmp_path: Path) -> None:
    """The allowlist table at the end of the scrolling screen shows its rows too, not just the header."""
    entries = "".join(
        f'[[allowlist]]\nhash = "{i:016x}"\nreason = "x"\ncheck = "stashes"\n' for i in range(3)
    )
    app = make_app(tmp_path, config=entries)
    async with app.run_test(size=(120, 35)) as pilot:
        await pilot.pause()
        await pilot.press("4")
        await pilot.pause()
        table = app.screen.query_one("#allowlist")
        table.focus()
        await pilot.pause()
        assert table.size.height >= 1 + 3  # header + all three rows


async def test_settings_mcp(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    app = make_app(tmp_path)
    copied: list[str] = []
    monkeypatch.setattr(app, "copy_to_clipboard", copied.append)
    async with app.run_test(size=(100, 40)) as pilot:
        await pilot.pause()
        await pilot.press("4")
        await pilot.pause()
        screen = app.screen
        assert app.config.mcp.restrict_to_roots and app.config.mcp.writes == []
        screen.query_one("#mcp_network").value = "on"  # type: ignore[attr-defined]
        screen.query_one("#mcp_restrict").value = "off"  # type: ignore[attr-defined]
        writes = screen.query_one("#mcp_writes")
        writes.select("sync")  # type: ignore[attr-defined]
        writes.select("allowlist")  # type: ignore[attr-defined]
        await pilot.pause()
        assert app.config.mcp.writes == ["allowlist", "sync"]
        screen.query_one("#mcp-copy-code").press()  # type: ignore[attr-defined]
        screen.query_one("#mcp-copy-desktop").press()  # type: ignore[attr-defined]
        await pilot.pause()
        writes.deselect("sync")  # type: ignore[attr-defined]
        await pilot.pause()
    cfg = ConfigStore(tmp_path / "config.toml").load()
    assert cfg.mcp.network is True and cfg.mcp.restrict_to_roots is False
    assert cfg.mcp.writes == ["allowlist"]
    assert copied[0] == "claude mcp add repo-doctor -- repo-doctor mcp"
    assert '"command": "repo-doctor"' in copied[1]


@respx.mock
@pytest.mark.usefixtures("allow_file")
async def test_remote_repos_and_clone(tmp_path: Path) -> None:
    src = fx.RepoBuilder.create(tmp_path / "srv" / "new")
    src.write("a", "a").commit()
    target_root = tmp_path / "projects"
    target_root.mkdir()
    (target_root / "existing").mkdir()
    api = "https://git.example.ts.net:3000/api/v1"
    respx.get(f"{api}/users/me/repos").respond(
        json=[
            {
                "full_name": "me/new",
                "private": True,
                "clone_url": str(src.path),
                "ssh_url": str(src.path),
            },
            {"full_name": "someone/api-gateway", "private": False},
        ]
    )
    cfg = (
        f'[[roots]]\npath = "{target_root}"\n'
        '[[forges]]\nname = "forgejo"\ntype = "forgejo"\nurl = "https://git.example.ts.net:3000"\nuser = "me"\n'
    )
    result = sample_result()
    for r in result.repos:
        for rm in r.remotes:
            rm.owner_path = f"someone/{r.name}"
    app = make_app(tmp_path, config=cfg, result=result)
    async with app.run_test(size=(120, 40)) as pilot:
        await pilot.pause()
        await pilot.press("3")
        await settle(app, pilot)
        screen = app.screen
        assert isinstance(screen, RemoteScreen)
        assert [r.full_name for _, r in screen.missing] == ["me/new"]
        await pilot.press("c")
        await pilot.pause()
        dlg = app.screen
        assert app.focused is not None and app.focused.id == "cancel"
        await pilot.press("enter")  # Cancel → nothing
        assert not (target_root / "new").exists()
        await pilot.press("c")
        await pilot.pause()
        app.screen.query_one("#dirname").value = "existing"  # type: ignore[attr-defined]
        await pilot.pause()
        assert "already exists" in screen_text(app)
        app.screen.query_one("#dirname").value = "new"  # type: ignore[attr-defined]
        await pilot.pause()
        await pilot.press("tab")
        await pilot.press("enter")
        await settle(app, pilot)
        assert dlg is not None
        assert (target_root / "new" / "a").exists()
        await pilot.press("v")
        assert "local without" in screen_text(app)


async def test_remote_offline(tmp_path: Path) -> None:
    app = make_app(tmp_path, offline=True)
    async with app.run_test(size=(100, 31)) as pilot:
        await pilot.pause()
        await pilot.press("3")
        await wait_until(pilot, lambda: "Offline" in screen_text(app), "Remote screen")
        await pilot.press("c")


@pytest.mark.parametrize("size", [(80, 24), (60, 20), (160, 48)])
async def test_responsive(tmp_path: Path, size: tuple[int, int]) -> None:
    app = make_app(tmp_path)
    async with app.run_test(size=size) as pilot:
        await pilot.pause()
        text = screen_text(app)
        if size[0] < 80:  # #220: a message instead of the layout, keys do not close it
            from repo_doctor.tui.screens.narrow import TooNarrowScreen

            assert "HOSTING" not in text and "80" in text
            for key in ("escape", "q", "0", "enter", "f"):
                await pilot.press(key)
                await pilot.pause()
                assert isinstance(app.screen, TooNarrowScreen)
            return
        d = dash(app)
        assert d.query_one("#sidebar").display == (size[0] >= 100)
        if size[0] >= 80:
            assert "NEXT STEP" in text  # #215: the next step takes precedence over activity
        for key in ("enter", "f", "1", "2", "4", "5", "question_mark"):
            await pilot.press(key)
            await pilot.pause()
            await pilot.press("escape")
            await pilot.pause()


async def test_wizard_guards(tmp_path: Path) -> None:
    root = tmp_path / "zz-repos"
    fx.RepoBuilder.create(root / "r")
    app = make_app(tmp_path, config=None)
    async with app.run_test(size=(100, 31)) as pilot:
        await pilot.pause()
        app.screen.query_one("#folders").focus()
        await pilot.press("1")  # switching screens is blocked in the wizard
        assert isinstance(app.screen, WizardScreen)
        path = app.screen.query_one("#path")
        path.focus()
        for ch in str(tmp_path / "zz-rep"):
            await pilot.press(ch)
        await pilot.pause(0.2)
        await pilot.press("tab")  # accepts the path suggestion
        assert path.value.endswith("/zz-repos/")  # type: ignore[attr-defined]
        await pilot.press("enter")
        await settle(app, pilot)
        await pilot.press("escape")
        assert isinstance(app.screen, ConfirmDialog)
        await pilot.press("enter")  # Cancel
        assert isinstance(app.screen, WizardScreen)
    assert not (tmp_path / "config.toml").exists()


async def test_search_resets_hidden_selection(tmp_path: Path) -> None:
    app = make_app(tmp_path)
    async with app.run_test(size=(100, 31)) as pilot:
        await pilot.pause()
        await pilot.press("slash", "z", "z", "z", "q")
        await pilot.pause()
        assert app.selected_path is None


async def test_export_asks_before_overwrite(tmp_path: Path) -> None:
    target = tmp_path / "r.md"
    target.write_text("original")
    app = make_app(tmp_path)
    async with app.run_test(size=(100, 31)) as pilot:
        await pilot.pause()
        await pilot.press("5")
        app.screen.query_one("#path").value = str(target)  # type: ignore[attr-defined]
        await pilot.press("e")
        await pilot.pause()
        assert isinstance(app.screen, ConfirmDialog)
        await pilot.press("enter")
        assert target.read_text() == "original"
        await pilot.press("e", "tab", "enter")
        await pilot.pause()
    assert target.read_text().startswith("# repo-doctor")


async def test_columns_follow_panel_width(tmp_path: Path) -> None:
    app = make_app(tmp_path)
    async with app.run_test(size=(84, 30)) as pilot:
        await pilot.pause()
        d = dash(app)
        assert not d.query_one("#sidebar").display
        await pilot.press("b")  # left panel toggle removed (#89): the panel stays hidden
        await pilot.pause()
        assert not d.query_one("#sidebar").display
        cols = d._columns()
        assert cols.name_w >= 13
        assert not cols.show_activity
        assert "infra-notes" in screen_text(app)


async def test_wizard_keys_are_remappable(tmp_path: Path) -> None:
    root = tmp_path / "w"
    fx.RepoBuilder.create(root / "r")
    repos = sample_result().repos[:1]
    cfg = tmp_path / "config.toml"
    app = make_app(tmp_path, config=None, scanner_factory=fake_factory(repos, 0.01))
    app.config.keys = {"wizard_finish": "f2"}
    async with app.run_test(size=(100, 31)) as pilot:
        await pilot.pause()
        app.set_keymap({"wizard_finish": "f2"})
        app.keymap_ids["wizard_finish"] = "f2"
        app.screen.query_one("#path").value = str(root)  # type: ignore[attr-defined]
        await pilot.press("f2")
        await wait_until(pilot, lambda: isinstance(app.screen, DashboardScreen), "dashboard")
        await app.workers.wait_for_complete()
    assert cfg.exists()


async def test_dialogs_enter_saves(tmp_path: Path) -> None:
    app = make_app(tmp_path, config="")
    async with app.run_test(size=(120, 40)) as pilot:
        await pilot.pause()
        await pilot.press("2", "n")
        await pilot.pause()
        app.screen.query_one("#name").value = "gh"  # type: ignore[attr-defined]
        app.screen.query_one("#source").value = "none"  # type: ignore[attr-defined]
        app.screen.query_one("#user").focus()
        await pilot.press("enter")  # Enter in a field saves just like ctrl+s
        await pilot.pause()
        assert [f.name for f in app.config.forges] == ["gh"]
    from repo_doctor.keymap import grouped

    g = grouped()
    assert ("ctrl+s", "save and scan") in g["First-run wizard"]
    assert ("ctrl+s", "save / confirm form") in g["Form dialogs"]


async def test_scan_on_start_is_opt_in(tmp_path: Path) -> None:
    repos = sample_result().repos[:2]
    app = make_app(tmp_path, auto_scan=True, scanner_factory=fake_factory(repos, 0.01))
    async with app.run_test(size=(100, 31)) as pilot:
        await pilot.pause()
        assert app.scanner is None  # default: only the last result, no scan
    app = make_app(
        tmp_path,
        config=CONFIG + "\n[ui]\nscan_on_start = true\n",
        auto_scan=True,
        scanner_factory=fake_factory(repos, 0.01),
    )
    async with app.run_test(size=(100, 31)) as pilot:
        await pilot.pause()
        assert app.scanner is not None
        await app.workers.wait_for_complete()


async def test_quit_stops_running_scan(tmp_path: Path) -> None:
    from repo_doctor import gitwrap

    repos = sample_result().repos
    app = make_app(
        tmp_path,
        result=sample_result().model_copy(update={"repos": []}),
        scanner_factory=fake_factory(repos, 0.2),
    )
    async with app.run_test(size=(100, 31)) as pilot:
        await pilot.pause()
        await pilot.press("R")
        await wait_until(pilot, lambda: app.scanning, "scan running")
        scanner = app.scanner
        await pilot.press("ctrl+q")
    assert scanner is not None and scanner.cancelled
    assert gitwrap.aborted()
    assert app.return_code == 0


async def test_open_editor_gui_runs_detached(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    launched: list[list[str]] = []
    monkeypatch.setattr("repo_doctor.tui.screens.detail.open_in_editor_detached", launched.append)
    result = sample_result()
    repo = next(r for r in result.repos if r.name == "infra-notes")
    repo.path = str(tmp_path / "infra-notes")
    finding = next(f for f in repo.findings if f.location.path)
    target = Path(repo.path) / str(finding.location.path)
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text("x\n")
    app = make_app(tmp_path, config=CONFIG + '\n[ui]\neditor = "gedit"\n', result=result)
    async with app.run_test(size=(100, 31)) as pilot:
        await pilot.pause()
        app.open_detail(repo.path)
        await pilot.pause()
        detail = app.screen
        assert isinstance(detail, DetailScreen)
        detail.current = finding
        detail.action_open_editor()
        await pilot.pause()
        assert launched and launched[0][0] == "gedit" and launched[0][-1] == str(target)
        assert isinstance(app.screen, DetailScreen)  # the TUI was not suspended


async def test_settings_editor_choice(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from textual.widgets import Input, Static

    present = {"nvim", "code"}
    monkeypatch.setattr(
        "repo_doctor.tui.util.shutil.which", lambda n: f"/usr/bin/{n}" if n in present else None
    )
    monkeypatch.setenv("EDITOR", "nano")
    monkeypatch.delenv("VISUAL", raising=False)
    app = make_app(tmp_path)
    async with app.run_test(size=(120, 40)) as pilot:
        await pilot.press("4")
        await pilot.pause()
        screen = app.screen
        info = screen.query_one("#editor-info", Static)
        assert "nano (from: $EDITOR) – ⚠ not installed" in str(info.render())
        custom = screen.query_one("#editor", Input)
        assert not custom.display
        choice = screen.query_one("#editor-choice")
        choice.value = "code"  # type: ignore[attr-defined]
        await pilot.pause()
        assert app.config.ui.editor == "code"
        assert str(info.render()) == "Will run: code (from: Settings)"
        choice.value = "__custom__"  # type: ignore[attr-defined]
        await pilot.pause()
        assert custom.display and app.config.ui.editor == "code"
        custom.value = "nvim -p"
        await pilot.pause()
        assert app.config.ui.editor == "nvim -p"
        choice.value = "__auto__"
        await pilot.pause()
        assert app.config.ui.editor is None and not custom.display
    # a custom command that is not in the list shows as "custom" when opened
    app = make_app(tmp_path, config=CONFIG + '\n[ui]\neditor = "nvim -p"\n')
    async with app.run_test(size=(120, 40)) as pilot:
        await pilot.press("4")
        await pilot.pause()
        assert app.screen.query_one("#editor-choice").value == "__custom__"
        assert app.screen.query_one("#editor", Input).value == "nvim -p"


def test_scan_dots_animate_and_stack() -> None:
    from repo_doctor.tui.widgets.vitals import scan_dots

    assert scan_dots(20, 0) != scan_dots(20, 5)
    assert scan_dots(20, 3) == scan_dots(20, 3)  # a pure function of the frame
    assert all(len(scan_dots(w, 7)) == w for w in (10, 20))
    # one column often holds several at once (a braille cell carries up to 8 dots)
    assert any(m & (m - 1) for f in range(60) for m in scan_dots(20, f))


def test_scan_bar_is_green_where_filled() -> None:
    from repo_doctor.tui.widgets.vitals import scan_bar

    for frame in range(40):
        bar = scan_bar(10, 5, 10, frame, PALETTE)
        assert bar.cell_len == 10
        # the animation must not bleed into the green bar (#89): the filled part has no dots
        assert bar.plain[:5] == " " * 5
        assert [s.style.bgcolor.name for s in bar.spans[:5]] == [PALETTE.ok] * 5  # type: ignore[union-attr]
        assert [s.style.bgcolor.name for s in bar.spans[5:]] == [PALETTE.dim] * 5  # type: ignore[union-attr]
    # in the right part the dots do appear
    assert any(scan_bar(10, 5, 10, f, PALETTE).plain[5:].strip() for f in range(40))


async def test_dashboard_tabs_show_settings(tmp_path: Path) -> None:
    """Settings is in the tab bar (#89, #214): in full at 120 columns (without the app name,
    #285), shortened at 105."""
    app = make_app(tmp_path)
    async with app.run_test(size=(120, 40)) as pilot:
        await pilot.pause()
        assert "Settings" in screen_text(app)
    app = make_app(tmp_path)
    async with app.run_test(size=(105, 32)) as pilot:
        await pilot.pause()
        assert "Sett." in screen_text(app) and "Settings" not in screen_text(app)


async def test_group_header_is_not_a_cursor_stop(tmp_path: Path) -> None:
    """#215: j/k skips group headers; collapse only with z, expand with z or ⏎ on a collapsed one."""
    app = make_app(tmp_path)
    async with app.run_test(size=(160, 48)) as pilot:
        await pilot.pause()
        d = dash(app)
        lst = d.query_one(TriageList)
        lst.focus()
        last_high = max(i for i, g in enumerate(d._row_groups) if g == "high" and d._row_paths[i])
        lst.highlighted = last_high
        await pilot.press("j")
        idx = lst.highlighted
        assert idx is not None and d._row_paths[idx] is not None  # not the MED header
        assert d._row_groups[idx] == "medium"
        await pilot.press("z")  # collapses the MED group, cursor on the collapsed header
        assert "medium" in d.state.collapsed
        idx = lst.highlighted
        assert idx is not None and d._row_paths[idx] is None
        await pilot.press("enter")  # ⏎ on a collapsed header expands it, cursor on the first repo
        assert "medium" not in d.state.collapsed
        idx = lst.highlighted
        assert idx is not None and d._row_groups[idx] == "medium" and d._row_paths[idx]
        await pilot.press("enter")  # on a repo it opens the card, does not collapse
        await pilot.pause()
        assert isinstance(app.screen, DetailScreen)


async def test_next_step_column_and_hidden_by_filter(tmp_path: Path) -> None:
    from repo_doctor.tui.next_step import FixBranch

    app = make_app(tmp_path)
    async with app.run_test(size=(160, 48)) as pilot:
        await pilot.pause()
        d = dash(app)
        text = screen_text(app)
        assert "NEXT STEP" in text and "nothing to do" in text
        assert "WHY THE SCORE IS LOW" in text and "WHAT TO DO" in text
        # loading fix branches after start (a thread) could otherwise remove the branch again
        await settle(app, pilot)
        api = next(r for r in app.result.repos if r.name == "api-gateway")
        app.fix_branches[api.path] = FixBranch("repo-doctor/fixes-2026-12-15", pushed=False)
        app._refresh_views()
        await pilot.pause()
        text = screen_text(app)
        assert "publishing · branch waiting for push" in text
        assert "1 branch waiting for push" in text  # "What now" in the top bar
        # the block title drops the "·" when the left panel is too narrow (fit_title)
        assert re.search(r"RUNNING AND WAITING( ·)? 1", text) and "api-gateway" in text
        await pilot.press("P")  # problem repos only
        await pilot.pause()
        assert d.state.filters.problems_only
        assert "2 repos hidden by the filter “problem repos only” (P shows them)" in screen_text(
            app
        ).replace("\n", "")


async def test_running_in_status_line_when_sidebar_hidden(tmp_path: Path) -> None:
    """#220: without the left panel "Running and waiting" is on the right of the status line."""
    app = make_app(tmp_path)
    async with app.run_test(size=(90, 30)) as pilot:
        await pilot.pause()
        d = dash(app)
        assert d.status_right() is None
        repo = app.result.repos[0]
        app.workflows.live[repo.path] = "waiting for CI"
        app._refresh_views()
        await pilot.pause()
        right = d.status_right()
        assert right is not None and repo.name in right.plain
        assert "RUNNING AND WAITING · " in screen_text(app)
        app.workflows.live.clear()


def test_action_groups_and_short_description() -> None:
    from repo_doctor.models import Severity
    from repo_doctor.tui.screens.detail import action_group, short_desc
    from tests.sample import F

    assert action_group(F("license-missing", "LICENSE is missing", fixable=True)) == "fix"
    assert action_group(F("forge-branch-rules", "main: merge does not require CI")) == "forge"
    assert action_group(F("unsigned-commits", "25 of 100 commits are unsigned")) == "review"
    assert action_group(F("python-risks", "shell=True", Severity.MEDIUM)) == "manual"
    tok = F("secrets-tree", "token", kind="GitHub token", path="deploy.sh", line=2)
    assert short_desc(tok) == "GitHub token · deploy.sh:2"
    assert short_desc(F("readme-missing", "README is missing")) == "README is missing"


async def test_card_groups_by_action_and_toggles(tmp_path: Path) -> None:
    app = make_app(tmp_path)
    async with app.run_test(size=(160, 44)) as pilot:
        await pilot.pause()
        await pilot.press("enter")
        await pilot.pause()
        screen = app.screen
        assert isinstance(screen, DetailScreen)
        text = screen_text(app)
        assert "TREATMENT FIXES" in text and "BY HAND" in text and "TO REVIEW" in text
        assert "WHAT THE TREATMENT DOES" in text and "why:" in text
        assert "treatment (3 fixes)" in text.replace("\n", "")
        await pilot.press("alt+g")
        await pilot.pause()
        assert not screen.by_action
        assert "Security" in screen_text(app) and "TREATMENT FIXES" not in screen_text(app)


def test_narrow_next_step_is_key_and_first_word() -> None:
    from repo_doctor.tui.next_step import Step
    from repo_doctor.tui.theme import PALETTE as p
    from repo_doctor.tui.widgets.triage import step_text

    step = Step("open_fix", "treatment · 4 fixes, 2 secrets by hand", "accent")
    assert step_text(step, p, lambda a: "f", 40).plain.rstrip() == (
        "f treatment · 4 fixes, 2 secrets by hand"
    )
    assert step_text(step, p, lambda a: "f", 14).plain.rstrip() == "f treatment"
    plain = Step("", "commit changes, then f treatment", "med")
    assert step_text(plain, p, lambda a: a, 12).plain.rstrip() == "commit"


async def test_too_narrow_terminal_shows_message_and_recovers(tmp_path: Path) -> None:
    from repo_doctor.tui.screens.narrow import TooNarrowScreen

    app = make_app(tmp_path)
    async with app.run_test(size=(100, 30)) as pilot:
        await pilot.pause()
        assert not isinstance(app.screen, TooNarrowScreen)
        await pilot.resize_terminal(70, 24)
        await pilot.pause()
        assert isinstance(app.screen, TooNarrowScreen)
        assert "at least 80 columns wide (now 70)" in " ".join(screen_text(app).split())
        await pilot.resize_terminal(75, 24)
        await pilot.pause()
        assert "(now 75)" in screen_text(app)
        await pilot.resize_terminal(100, 30)
        await pilot.pause()
        assert not isinstance(app.screen, TooNarrowScreen)


async def test_tabs_shorten_before_numbers_without_brand(tmp_path: Path) -> None:
    from repo_doctor.tui.widgets.chrome import _tabs_text

    app = make_app(tmp_path)
    async with app.run_test(size=(160, 40)) as pilot:
        await pilot.pause()
        wide = _tabs_text(app, "dashboard", 200).plain
        full = _tabs_text(app, "dashboard", 100).plain
        mid = _tabs_text(app, "dashboard", 92).plain
        narrow = _tabs_text(app, "dashboard", 60).plain
        # #285: the app name is not in the bar, the first tab is Dashboard
        assert "repo-doctor" not in wide and wide.startswith(" 0 Dashboard ")
        assert "Tools" in wide and "Overview" not in wide
        # the freed space goes to the tabs: full names fit into 100 columns (113 before)
        assert "Hostings" in full and "Tools" in full
        assert "Host." in mid and "Hostings" not in mid
        assert "Host." not in narrow and "Dashboard" in narrow


async def test_tabs_full_mode_detected(tmp_path: Path) -> None:
    """ "Tools" has the same full and short name: shortened tabs must not be taken for full
    ones (the bar would then shorten the names even when the full ones fit next to the
    connection state)."""
    from repo_doctor.tui.widgets.chrome import TopBar

    app = make_app(tmp_path)
    async with app.run_test(size=(150, 35)) as pilot:
        await pilot.pause()
        for width in (131, 125, 118, 112):
            await pilot.resize_terminal(width, 35)
            await pilot.pause()
            line = str(app.screen.query_one(TopBar).content).split("\n")[0]
            assert "repo-doctor" not in line, (width, line)
            assert line.startswith(" 0 Dashboard ") and "Hostings" in line, (width, line)


def test_waiting_block_title_never_wraps() -> None:
    from repo_doctor.tui.screens.dashboard import fit_title

    assert fit_title("WAITING", 3, 21) == "WAITING · 3"
    assert fit_title("RUNNING AND WAITING", 1, 21) == "RUNNING AND WAITING 1"
    assert fit_title("RUNNING AND WAITING", 12, 21) == "RUNNING AND WAITING"
    assert fit_title("RUNNING AND WAITING", 0, 21) == "RUNNING AND WAITING"


async def test_remote_list_arriving_after_screen_closed_does_not_crash(tmp_path: Path) -> None:
    """The remote repo list arrives only after the screen was closed: used to raise NoMatches '#remote-page'."""
    app = make_app(tmp_path)
    async with app.run_test(size=(120, 35)) as pilot:
        await pilot.pause()
        screen = RemoteScreen()
        app.push_screen(screen)
        await pilot.pause()
        app.pop_screen()
        await pilot.pause()
        screen.loaded = True
        screen.render_view()
        await pilot.pause()


async def test_cli_folders_scan_at_start_and_keep_saved_scan(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """`repo-doctor ~/folder`: scans right away and changes neither the saved last scan nor the history."""
    from repo_doctor import history

    saved: list[object] = []
    monkeypatch.setattr(history, "save_last_scan", lambda *a, **k: saved.append(a))
    monkeypatch.setattr(history, "record", lambda *a, **k: saved.append(a))
    repos = sample_result().repos[:1]
    app = make_app(
        tmp_path,
        scanner_factory=fake_factory(repos, 0.01),
        roots_override=[str(tmp_path)],
        auto_scan=True,
    )
    async with app.run_test(size=(120, 35)) as pilot:
        await pilot.pause()
        assert app.scan_worker is not None
        await app.workers.wait_for_complete()
        await pilot.pause()
        assert [r.name for r in app.result.repos] == [r.name for r in repos]
    assert saved == []


@pytest.mark.parametrize("one_off", [True, False], ids=["cli-folders", "saved-folders"])
async def test_cli_folders_do_not_show_delta_from_saved_history(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, one_off: bool
) -> None:
    """The change "since yesterday" from the saved history belongs to the saved folders, not to a one-off scan."""
    from repo_doctor import history

    monkeypatch.setattr(history, "previous_delta", lambda *a, **k: {"high": 3})
    monkeypatch.setattr(history, "save_last_scan", lambda *a, **k: None)
    monkeypatch.setattr(history, "record", lambda *a, **k: None)
    app = make_app(
        tmp_path,
        scanner_factory=fake_factory(sample_result().repos[:1], 0.01),
        roots_override=[str(tmp_path)] if one_off else None,
        auto_scan=True,
        history_delta=None,  # as in a real start: from the history
    )
    async with app.run_test(size=(120, 35)) as pilot:
        await pilot.pause()
        if not one_off:
            app.start_scan()
        await app.workers.wait_for_complete()
        await pilot.pause()
        status = app.screen.status_default()  # type: ignore[attr-defined]
    assert status is not None
    if one_off:
        assert app.history_delta == {}
        assert "yesterday" not in status.text
    else:
        assert "since yesterday: +3 ▲ HIGH" in status.text


def test_cli_folders_do_not_load_saved_scan(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The saved last scan belongs to other folders: with folders from the command line it is not loaded."""
    from repo_doctor import history

    loaded: list[object] = []

    def load_last_scan(*a: object, **k: object) -> object:
        loaded.append(a)
        return sample_result()

    monkeypatch.setattr(history, "load_last_scan", load_last_scan)
    cfg = tmp_path / "config.toml"
    cfg.write_text(CONFIG)

    def start(roots: list[str] | None) -> RepoDoctorApp:
        return RepoDoctorApp(
            store=ConfigStore(cfg),
            roots_override=roots,
            auto_scan=False,
            load_cache=True,
            update_checker=lambda: None,
            history_delta={},
        )

    one_off = start([str(tmp_path)])
    assert loaded == []
    assert one_off.result.repos == []
    assert not one_off.stale_cache
    saved = start(None)  # control: without command-line folders the saved scan is loaded
    assert loaded
    assert saved.result.repos
