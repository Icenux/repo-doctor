"""A result from a worker thread that finishes only after the screen is closed (#260).

Every screen with work in a thread hands over the result via `screens.base.deliver`: a closed
screen does not draw it (its widgets are gone), an open one does – and an error on it passes on.
"""

from __future__ import annotations

import asyncio
import importlib
import inspect
import pkgutil
import re
import threading
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest
from textual.css.query import NoMatches
from textual.screen import Screen

from repo_doctor import schedule
from repo_doctor.forges.base import ForgeRepo
from repo_doctor.gitwrap import Git
from repo_doctor.tui import screens as screens_pkg
from repo_doctor.tui.app import RepoDoctorApp
from repo_doctor.tui.screens.base import ThreadWorkMixin, deliver
from repo_doctor.tui.screens.cleanup import CleanupScreen
from repo_doctor.tui.screens.detail import DetailScreen
from repo_doctor.tui.screens.fix import FixScreen
from repo_doctor.tui.screens.folders import FoldersScreen
from repo_doctor.tui.screens.forms import CloneRequest, RootDialog
from repo_doctor.tui.screens.publish import PublishScreen
from repo_doctor.tui.screens.remote import RemoteScreen
from repo_doctor.tui.screens.settings import SettingsScreen
from repo_doctor.tui.screens.sync import SyncScreen
from repo_doctor.tui.screens.tools import ToolsScreen
from repo_doctor.tui.screens.wizard import WizardScreen
from tests.tui_helpers import make_app, notes

TUI = Path(__file__).resolve().parents[1] / "src" / "repo_doctor" / "tui"


class FakeSchedule:
    ScheduleError = schedule.ScheduleError

    def status(self) -> schedule.Status:
        return schedule.Status(False)


def _first_path(app: RepoDoctorApp) -> str:
    return app.result.repos[0].path


# screen → (how to create it, which thread work, with which arguments)
Case = tuple[Callable[[RepoDoctorApp], Screen[Any]], str, Callable[[Path], tuple[Any, ...]]]
CASES: dict[type[Screen[Any]], Case] = {
    SyncScreen: (lambda app: SyncScreen(), "load", lambda tmp: (False,)),
    CleanupScreen: (lambda app: CleanupScreen(), "load", lambda tmp: ()),
    ToolsScreen: (lambda app: ToolsScreen(), "refresh_tools", lambda tmp: ()),
    FoldersScreen: (lambda app: FoldersScreen(), "count_repos", lambda tmp: ()),
    FixScreen: (lambda app: FixScreen(_first_path(app)), "prepare", lambda tmp: ()),
    PublishScreen: (lambda app: PublishScreen(_first_path(app)), "load", lambda tmp: ()),
    DetailScreen: (
        lambda app: DetailScreen(_first_path(app)),
        "do_export_sbom",
        lambda tmp: (tmp, str(tmp / "missing" / "sbom.json")),
    ),
    SettingsScreen: (lambda app: SettingsScreen(), "refresh_schedule", lambda tmp: ()),
    RemoteScreen: (
        lambda app: RemoteScreen(),
        "do_clone",
        lambda tmp: (
            CloneRequest("file:///nekde/proj.git", tmp / "proj"),
            "github",
            ForgeRepo("someone/proj", "main", False),
        ),
    ),
    RootDialog: (lambda app: RootDialog(), "_probe", lambda tmp: (str(tmp),)),
    WizardScreen: (lambda app: WizardScreen(), "probe", lambda tmp: (str(tmp),)),
}


def _screens_with_thread_work() -> set[type[Screen[Any]]]:
    found: set[type[Screen[Any]]] = set()
    for info in pkgutil.iter_modules(screens_pkg.__path__):
        module = importlib.import_module(f"{screens_pkg.__name__}.{info.name}")
        for _name, cls in inspect.getmembers(module, inspect.isclass):
            if cls.__module__ != module.__name__ or not issubclass(cls, Screen):
                continue
            if "thread=True" in inspect.getsource(cls):
                found.add(cls)
    return found


def test_every_screen_with_thread_work_is_covered() -> None:
    """A new screen with thread work must be added to CASES (and pass the test below)."""
    found = _screens_with_thread_work()
    assert found == set(CASES)
    # the thread knows the app even after the screen is closed (otherwise `self.app` fails with NoActiveAppError)
    assert [c.__name__ for c in found if not issubclass(c, ThreadWorkMixin)] == []


def test_screens_never_call_from_thread_directly() -> None:
    """Screens and widgets hand over thread results only via `deliver` / `notify_from_thread`."""
    allowed = TUI / "screens" / "base.py"
    offenders = [
        f"{path.relative_to(TUI)}:{n}"
        for folder in ("screens", "widgets")
        for path in sorted((TUI / folder).rglob("*.py"))
        if path != allowed
        for n, line in enumerate(path.read_text(encoding="utf-8").splitlines(), start=1)
        if re.search(r"\bcall_from_thread\b", line)
    ]
    assert offenders == []


def test_app_never_imports_private_textual_modules() -> None:
    """Only the public Textual API (#277): internal modules (`textual._context`…) change without notice."""
    src = TUI.parent
    offenders = [
        f"{path.relative_to(src)}:{n}: {line.strip()}"
        for path in sorted(src.rglob("*.py"))
        for n, line in enumerate(path.read_text(encoding="utf-8").splitlines(), start=1)
        if re.search(r"^\s*(from|import)\s+textual\.(\w+\.)*_\w", line)
    ]
    assert offenders == []


async def test_closed_screen_finds_its_app_from_a_thread(tmp_path: Path) -> None:
    """A thread without app context: a closed screen returns the app remembered at start."""
    app = make_app(tmp_path)
    async with app.run_test(size=(120, 35)) as pilot:
        await pilot.pause()
        screen = SyncScreen()
        app.push_screen(screen)
        await pilot.pause()
        await app.workers.wait_for_complete()
        seen: list[object] = []
        errors = await run_after_close(app, pilot, screen, lambda s: seen.append(s.app))
        assert errors == [] and seen == [app]
        assert not screen.is_attached  # a remembered app does not mean the screen is attached


async def run_after_close(
    app: RepoDoctorApp, pilot: Any, screen: Screen[Any], body: Callable[..., object], *args: Any
) -> list[BaseException]:
    """Thread work starts on an open screen and finishes only after the screen is closed.

    Returns errors raised in the thread (otherwise Textual would swallow them for a cancelled
    worker and crash the app for a non-cancelled one)."""
    gate, done = threading.Event(), threading.Event()
    errors: list[BaseException] = []

    def gated() -> None:
        try:
            gate.wait(10)
            body(screen, *args)
        except BaseException as err:
            errors.append(err)
        finally:
            done.set()

    screen.run_worker(gated, thread=True, exit_on_error=False)
    app.pop_screen()
    await pilot.pause()
    assert not screen.is_attached
    gate.set()
    assert await asyncio.to_thread(done.wait, 10)
    await pilot.pause()
    return errors


@pytest.mark.parametrize("cls", list(CASES), ids=lambda c: c.__name__)
async def test_result_after_screen_closed_does_not_crash(
    cls: type[Screen[Any]], tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The screen closes before the thread work finishes: previously NoMatches and an app crash."""
    monkeypatch.setattr(Git, "clone", staticmethod(lambda url, dest: None))
    make, worker, args = CASES[cls]
    app = make_app(tmp_path, schedule_backend=FakeSchedule())
    async with app.run_test(size=(140, 40)) as pilot:
        await pilot.pause()
        screen = make(app)
        app.push_screen(screen)
        await pilot.pause()
        await app.workers.wait_for_complete()
        body = getattr(type(screen), worker).__wrapped__  # body without @work
        errors = await run_after_close(app, pilot, screen, body, *args(tmp_path))
        assert app.is_running
    assert errors == []
    assert app.return_code in (None, 0)


async def test_closed_screen_can_still_keep_the_result(tmp_path: Path) -> None:
    """`closed=` gets the result when the screen is gone (e.g. to just remember the state)."""
    app = make_app(tmp_path)
    kept: list[object] = []
    async with app.run_test(size=(120, 35)) as pilot:
        await pilot.pause()
        screen = SyncScreen()
        app.push_screen(screen)
        await pilot.pause()
        await app.workers.wait_for_complete()

        def work(s: SyncScreen) -> None:
            deliver(s, s._loaded, [], False, closed=lambda *a: kept.append(a))

        errors = await run_after_close(app, pilot, screen, work)
    assert errors == []
    assert kept == [([], False)]


async def test_missing_widget_on_open_screen_still_surfaces(tmp_path: Path) -> None:
    """An open screen without the widget is a real error – `deliver` does not swallow it."""
    app = make_app(tmp_path)
    raised: list[BaseException] = []
    async with app.run_test(size=(120, 35)) as pilot:
        await pilot.pause()
        screen = SyncScreen()
        app.push_screen(screen)
        await pilot.pause()

        def broken() -> None:
            screen.query_one("#not-here")

        def work() -> None:
            try:
                deliver(screen, broken)
            except NoMatches as err:  # call_from_thread returns the error to the thread
                raised.append(err)

        app.run_worker(work, thread=True, exit_on_error=False)
        await app.workers.wait_for_complete()
        await pilot.pause()
    assert len(raised) == 1


async def test_late_apply_result_is_still_announced(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Cleanup finishes after the screen is closed: the result is announced, the table is not drawn."""
    from repo_doctor.cleanup import CleanResult
    from repo_doctor.tui.screens import cleanup as cleanup_screen

    monkeypatch.setattr(cleanup_screen, "apply_cleanup", lambda items, permanent: CleanResult())
    app = make_app(tmp_path)
    async with app.run_test(size=(120, 35)) as pilot:
        await pilot.pause()
        screen = CleanupScreen()
        app.push_screen(screen)
        await pilot.pause()
        await app.workers.wait_for_complete()
        body = getattr(type(screen).do_apply, "__wrapped__")  # noqa: B009
        assert await run_after_close(app, pilot, screen, body, [], False) == []
        texts = [getattr(n, "text", "") or getattr(n, "message", "") for n in notes(app)]
    assert any("Moved to trash" in t for t in texts)
