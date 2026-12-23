"""Snapshot testy obrazovek TUI."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest

from tests import factory as fx
from tests.sample import grouped_result, sample_result
from tests.tui_helpers import make_app

SIZES = [(80, 24), (100, 30), (160, 48)]  # #220: narrow, medium and wide terminal


def _fix_app(tmp: Path) -> Any:
    rb = fx.RepoBuilder.create(tmp / "infra-notes")
    rb.write(".gitignore", "node_modules/\ndist/\n").write("main.py", "print(1)\n").write(
        "util.py", "x=1\n"
    )
    rb.write("pyproject.toml", "[project]\nname='x'\n").commit()
    result = sample_result()
    result.repos[0].path = str(rb.path)
    return make_app(tmp, result=result)


async def _wait(pilot: Any) -> None:
    await pilot.pause()
    await pilot.app.workers.wait_for_complete()
    await pilot.pause()


@pytest.mark.parametrize("size", SIZES, ids=lambda s: f"{s[0]}x{s[1]}")
def test_dashboard(snap_compare: Any, tmp_path: Path, size: tuple[int, int]) -> None:
    assert snap_compare(make_app(tmp_path), terminal_size=size)


@pytest.mark.parametrize("size", SIZES, ids=lambda s: f"{s[0]}x{s[1]}")
def test_detail(snap_compare: Any, tmp_path: Path, size: tuple[int, int]) -> None:
    assert snap_compare(make_app(tmp_path), terminal_size=size, press=["enter", "j"])


@pytest.mark.parametrize("size", SIZES, ids=lambda s: f"{s[0]}x{s[1]}")
def test_fix_confirm(snap_compare: Any, tmp_path: Path, size: tuple[int, int]) -> None:
    async def run_before(pilot: Any) -> None:
        await pilot.press("f")
        await _wait(pilot)
        await pilot.press("enter")
        await pilot.pause()

    assert snap_compare(_fix_app(tmp_path), terminal_size=size, run_before=run_before)


@pytest.mark.parametrize("expand", [False, True], ids=["sbaleno", "rozbaleno"])
def test_detail_grouped(snap_compare: Any, tmp_path: Path, expand: bool) -> None:
    """Identical findings as one row with a place count; Enter expands the places (#255)."""
    press = ["enter", "enter", "j"] if expand else ["enter"]
    app = make_app(tmp_path, result=grouped_result())
    assert snap_compare(app, terminal_size=(100, 30), press=press)


# Wireframe size (100×31) – source of the images in the docs.
def test_wireframe_dashboard(snap_compare: Any, tmp_path: Path) -> None:
    assert snap_compare(make_app(tmp_path), terminal_size=(100, 31))


def test_wireframe_detail(snap_compare: Any, tmp_path: Path) -> None:
    assert snap_compare(make_app(tmp_path), terminal_size=(100, 31), press=["enter"])


def test_wireframe_fix(snap_compare: Any, tmp_path: Path) -> None:
    async def run_before(pilot: Any) -> None:
        await pilot.press("f")
        await _wait(pilot)
        await pilot.press("enter")
        await pilot.pause()

    assert snap_compare(_fix_app(tmp_path), terminal_size=(100, 31), run_before=run_before)


def test_dashboard_unchecked_repo(snap_compare: Any, tmp_path: Path) -> None:
    """Repo of a foreign owner: score "–" and the CANNOT BE CHECKED group (80×24)."""
    from repo_doctor.checks.meta import UnsafeOwnership
    from repo_doctor.models import RepoResult

    result = sample_result()
    result.repos = result.repos[:2]
    result.repos.append(
        RepoResult(
            path="/srv/sdilene/cizi",
            name="cizi-repo",
            root="~/projekty",
            score=None,
            untrusted_owner=True,
            findings=[UnsafeOwnership().for_path("/srv/sdilene/cizi")],
        )
    )
    assert snap_compare(make_app(tmp_path, result=result), terminal_size=(80, 24))


def test_detail_unchecked_repo(snap_compare: Any, tmp_path: Path) -> None:
    """Repo card of a foreign owner (80×24): only score "–", an explanation and a finding with steps."""
    from repo_doctor.checks.meta import UnsafeOwnership
    from repo_doctor.models import RepoResult

    result = sample_result()
    result.repos = [
        RepoResult(
            path="/srv/sdilene/cizi",
            name="cizi-repo",
            root="~/projekty",
            score=None,
            untrusted_owner=True,
            findings=[UnsafeOwnership().for_path("/srv/sdilene/cizi")],
        )
    ]
    app = make_app(tmp_path, result=result)
    assert snap_compare(app, terminal_size=(80, 24), press=["enter"])


def test_chrome_tab_screen(snap_compare: Any, tmp_path: Path) -> None:
    """Shared frame (#214) on a tabbed screen: active tab, breadcrumbs, footer."""
    assert snap_compare(make_app(tmp_path), terminal_size=(120, 30), press=["2"])


def test_chrome_statusline(snap_compare: Any, tmp_path: Path) -> None:
    """An action message goes to the status line, not a popup (#214)."""

    async def run_before(pilot: Any) -> None:
        pilot.app.notify("Sample message in the status line.")
        await pilot.pause()

    assert snap_compare(make_app(tmp_path), terminal_size=(100, 31), run_before=run_before)


@pytest.mark.parametrize("kind", ["before", "pending", "failure", "ready", "merged"])
def test_publish_states(
    snap_compare: Any, tmp_path: Path, kind: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Publishing fixes (#218): before push, waiting for CI, CI failed, ready, after merge."""
    import time

    from repo_doctor.tui.screens.publish import PublishScreen
    from tests.publish_states import state

    monkeypatch.setenv("TZ", "UTC")
    time.tzset()

    async def run_before(pilot: Any) -> None:
        app = pilot.app
        screen = PublishScreen(app.result.repos[0].path)
        app.push_screen(screen)
        await _wait(pilot)
        screen._loaded(state(kind))
        if screen._timer is not None:
            screen._timer.stop()
        if kind == "failure":
            await pilot.press("down", "down", "enter")  # expands the steps of the failed job
        await pilot.pause()

    assert snap_compare(make_app(tmp_path), terminal_size=(160, 40), run_before=run_before)


def test_publish_two_rows(snap_compare: Any, tmp_path: Path) -> None:
    """#220: in a narrower terminal the Publishing step cards are in two rows."""
    from repo_doctor.tui.screens.publish import PublishScreen
    from tests.publish_states import state

    async def run_before(pilot: Any) -> None:
        app = pilot.app
        screen = PublishScreen(app.result.repos[0].path)
        app.push_screen(screen)
        await _wait(pilot)
        screen._loaded(state("ready"))
        await pilot.pause()

    assert snap_compare(make_app(tmp_path), terminal_size=(100, 30), run_before=run_before)


def test_too_narrow(snap_compare: Any, tmp_path: Path) -> None:
    """#220: below 80 columns a clear message with the minimum width."""
    assert snap_compare(make_app(tmp_path), terminal_size=(70, 24))
