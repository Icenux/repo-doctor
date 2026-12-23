"""The treatment workflow in the TUI (#70): keys, running in the background, the Notifications block on the overview and navigation."""

from __future__ import annotations

import re
from pathlib import Path

import pytest
import respx

from repo_doctor import notify
from repo_doctor.tui.app import RepoDoctorApp
from repo_doctor.tui.screens.dashboard import DashboardScreen, SideBar
from repo_doctor.tui.screens.dialogs import ConfirmDialog
from repo_doctor.tui.screens.fix import FixScreen
from repo_doctor.tui.screens.publish import PublishScreen
from tests import factory as fx
from tests.test_publish import BRANCH, TOKEN, fix_repo
from tests.test_publish_tui import confirm, press_ok, result_for
from tests.test_tui import _messy, _result_for
from tests.test_workflow import OK, RUNNING, FakeGitHub, no_sleep
from tests.tui_helpers import CONFIG, make_app, notes, screen_text, settle, wait_until

pytestmark = pytest.mark.usefixtures("allow_file")

SIZE = (120, 40)


@pytest.fixture(autouse=True)
def desktop(monkeypatch: pytest.MonkeyPatch) -> list[tuple[str, str]]:
    """Desktop notifications are captured (never calls the real notify-send)."""
    sent: list[tuple[str, str]] = []

    def fake(title: str, text: str) -> notify.Delivery:
        sent.append((title, text))
        return notify.Delivery("desktop", True)

    monkeypatch.setattr(notify, "send_desktop", fake)
    return sent


def waiting(text: str, n: int) -> bool:
    """The "Running and waiting" heading with a count (it drops the `·` in a narrow panel)."""
    return re.search(rf"RUNNING AND WAITING(?: ·)? {n}\b", text) is not None


def _fix_ready(app: RepoDoctorApp) -> bool:
    return isinstance(app.screen, FixScreen) and app.screen.ready


def dash(app: RepoDoctorApp) -> DashboardScreen:
    assert isinstance(app.screen, DashboardScreen)
    return app.screen


async def test_fix_publish_asks_first_then_reports_a_problem_in_notifications(
    tmp_path: Path, desktop: list[tuple[str, str]]
) -> None:
    repo = _messy(tmp_path)  # a repo without a remote → the workflow stops before creating anything
    app = make_app(tmp_path, result=_result_for(repo))
    async with app.run_test(size=SIZE) as pilot:
        await pilot.pause()
        await pilot.press("f")
        await settle(app, pilot)
        # D does nothing without prepared fixes – wait for the state, not a fixed pause (#277)
        await wait_until(pilot, lambda: _fix_ready(app), "treatment ready")
        await pilot.press("D")  # all fixes are preselected
        dialog = await confirm(app, pilot)  # default choice Cancel
        text = str(dialog.body)
        assert "push" in text and "GREEN CI" in text and "never force" in text
        await pilot.press("enter")  # Cancel
        await settle(app, pilot)
        assert isinstance(app.screen, FixScreen) and not app.workflows.inbox.entries
        await pilot.press("P")  # the old key (#219) still works
        await confirm(app, pilot)
        assert any("key P is now D" in n.message for n in notes(app))
        await press_ok(app, pilot)
        # the workflow starts from the dialog answer and runs in a thread: wait for its last event
        await wait_until(
            pilot,
            lambda: bool(app.workflows.inbox.entries) and not app.workflows.active(str(repo)),
            "workflow finished",
        )
        await settle(app, pilot)
        d = dash(app)  # the treatment screen closed, the workflow ran in the background
        (entry,) = app.workflows.inbox.entries
        assert entry.kind == "refused" and "remote" in entry.text
        await wait_until(
            pilot,
            lambda: waiting(screen_text(app), 1),
            "Running and waiting block",
        )
        assert "infra-notes" in screen_text(app)
        assert d.rd.workflows.inbox.unread() == 1
    assert "repo-doctor/fixes" not in fx.git(repo, "branch")
    assert (
        desktop and "infra-notes" in desktop[0][1]
    )  # the error also arrived as a desktop notification


async def test_fix_publish_needs_a_selection_and_online_mode(tmp_path: Path) -> None:
    repo = _messy(tmp_path)
    app = make_app(tmp_path, result=_result_for(repo), offline=True)
    async with app.run_test(size=SIZE) as pilot:
        await pilot.pause()
        await pilot.press("f")
        await settle(app, pilot)
        await pilot.press("A", "P")  # A deselects all → nothing selected
        assert isinstance(app.screen, FixScreen)
        assert any("Nothing is selected" in n.message for n in notes(app))
        await pilot.press("A", "P")  # offline
        assert isinstance(app.screen, FixScreen)
        assert any("offline" in n.message for n in notes(app))


async def test_clicking_a_notification_opens_its_page_and_marks_it_read(tmp_path: Path) -> None:
    rb, _ = fix_repo(tmp_path)
    app = make_app(tmp_path, result=result_for(rb.path))
    async with app.run_test(size=SIZE) as pilot:
        await pilot.pause()
        entry = app.workflows.inbox.add(
            str(rb.path), "infra-notes", "ci_failed", "error", "CI of PR #7 failed (lint)."
        )
        app.on_inbox_changed()
        await pilot.pause()
        # an unread event and the repo's fix branch (waiting for a push)
        assert waiting(screen_text(app), 2)
        sidebar = dash(app).query_one(SideBar)
        sidebar.focus()
        sidebar.highlighted = sidebar.get_option_index(f"n:{entry.id}")
        await pilot.press("enter")
        await settle(app, pilot)
        assert isinstance(app.screen, PublishScreen) and app.screen.path == str(rb.path)
        assert app.workflows.inbox.unread() == 0
        await pilot.press("q")
        await pilot.pause()
        assert "RUNNING AND WAITING" in screen_text(app) and "all read" not in screen_text(app)


async def test_notification_of_a_repo_that_is_gone_only_warns(tmp_path: Path) -> None:
    app = make_app(tmp_path)
    async with app.run_test(size=SIZE) as pilot:
        await pilot.pause()
        entry = app.workflows.inbox.add("/missing", "lost", "merged", "ok", "done")
        app.on_inbox_changed()
        await pilot.pause()
        dash(app)._open_notification(f"n:{entry.id}")
        await pilot.pause()
        assert isinstance(app.screen, DashboardScreen)
        assert any("no longer in the scan results" in n.message for n in notes(app))


async def test_mark_all_read_by_key_and_by_item(tmp_path: Path) -> None:
    app = make_app(tmp_path)
    async with app.run_test(size=SIZE) as pilot:
        await pilot.pause()
        for i in range(7):
            app.workflows.inbox.add(f"/r{i}", f"r{i}", "pr", "info", "x")
        app.on_inbox_changed()
        await pilot.pause()
        text = screen_text(app)
        assert waiting(text, 7) and "r6" in text and "r1 " not in text  # last 4 only
        await pilot.press("N")
        await pilot.pause()
        assert app.workflows.inbox.unread() == 0


async def test_publish_page_finishes_the_fix_branch_in_background(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, desktop: list[tuple[str, str]]
) -> None:
    monkeypatch.setenv("RD_TEST_TOKEN", TOKEN)
    rb, _ = fix_repo(tmp_path)
    rb.git("remote", "set-url", "origin", "https://github.com/someone/proj.git")
    sha = rb.git("rev-parse", BRANCH).strip()
    rb.git("update-ref", f"refs/remotes/origin/{BRANCH}", sha)  # the push already happened
    config = CONFIG.replace(
        'name = "github"\ntype = "github"',
        'name = "github"\ntype = "github"\ntoken_env = "RD_TEST_TOKEN"',
    )
    with respx.mock:
        gh = FakeGitHub(rb, [[RUNNING], [OK]])
        app = make_app(tmp_path, config=config, result=result_for(rb.path))
        app.workflows.sleep = no_sleep
        async with app.run_test(size=SIZE) as pilot:
            await pilot.pause()
            await pilot.press("enter")
            await pilot.pause()
            await pilot.press("p")
            await settle(app, pilot)
            assert isinstance(app.screen, PublishScreen)
            await pilot.press("D")
            dialog = app.screen
            assert isinstance(dialog, ConfirmDialog) and "GREEN CI" in str(dialog.body)
            await press_ok(app, pilot)
            await settle(app, pilot)
            await settle(app, pilot)
            kinds = [e.kind for e in app.workflows.inbox.entries]
            assert kinds == ["merged", "pr"]
            assert gh.merge_calls == 1 and gh.create_calls == 1
            assert not app.workflows.active(str(rb.path))
    assert desktop == []  # success does not disturb with a desktop notification


async def test_only_one_workflow_per_repo(tmp_path: Path) -> None:
    app = make_app(tmp_path)
    async with app.run_test(size=SIZE) as pilot:
        await pilot.pause()
        path = "/somewhere/repo"
        app.workflows.live[path] = "waiting for CI"
        assert app.workflows.start_publish(path) is False
        await pilot.pause()
        assert any("already running" in n.message for n in notes(app))
        app.on_inbox_changed()
        await pilot.pause()
        assert "RUNNING AND WAITING" in screen_text(app) and "⟳" in screen_text(app)
