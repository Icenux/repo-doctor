"""Snapshot testy obrazovek TUI."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest

from tests import factory as fx
from tests.sample import grouped_result, sample_result
from tests.tui_helpers import make_app

SIZES = [(80, 24), (100, 30), (160, 48)]  # #220: úzký, střední a široký terminál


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
    """Stejné nálezy jako jeden řádek s počtem míst; Enter rozbalí seznam míst (#255)."""
    press = ["enter", "enter", "j"] if expand else ["enter"]
    app = make_app(tmp_path, result=grouped_result())
    assert snap_compare(app, terminal_size=(100, 30), press=press)


# Velikost wireframů (100×31) – zdroj obrázků v dokumentaci.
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
    """Repo cizího vlastníka: skóre „–“ a skupina NELZE ZKONTROLOVAT (80×24)."""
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
    """Karta repa cizího vlastníka (80×24): jen skóre „–“, vysvětlení a nález s postupem."""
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
    """Společná kostra (#214) na obrazovce se záložkou: aktivní záložka, drobečky, patička."""
    assert snap_compare(make_app(tmp_path), terminal_size=(120, 30), press=["2"])


def test_chrome_statusline(snap_compare: Any, tmp_path: Path) -> None:
    """Hláška akce jde do stavového řádku, ne do vyskakovací (#214)."""

    async def run_before(pilot: Any) -> None:
        pilot.app.notify("Ukázková hláška ve stavovém řádku.")
        await pilot.pause()

    assert snap_compare(make_app(tmp_path), terminal_size=(100, 31), run_before=run_before)


@pytest.mark.parametrize("kind", ["before", "pending", "failure", "ready", "merged"])
def test_publish_states(
    snap_compare: Any, tmp_path: Path, kind: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Odeslání oprav (#218): před pushem, čeká na CI, CI selhala, připraveno, po merge."""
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
            await pilot.press("down", "down", "enter")  # rozbalí kroky selhaného jobu
        await pilot.pause()

    assert snap_compare(make_app(tmp_path), terminal_size=(160, 40), run_before=run_before)


def test_publish_two_rows(snap_compare: Any, tmp_path: Path) -> None:
    """#220: v užším terminálu jsou karty kroků Odeslání ve dvou řadách."""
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
    """#220: pod 80 sloupců srozumitelná hláška s minimální šířkou."""
    assert snap_compare(make_app(tmp_path), terminal_size=(70, 24))
