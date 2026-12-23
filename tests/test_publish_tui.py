"""Publishing fixes in the TUI: key → preview in a dialog (default "Cancel") → execution."""

from __future__ import annotations

from pathlib import Path
from typing import Any
from unittest.mock import AsyncMock

import httpx
import pytest
import respx

from repo_doctor.gitwrap import Git
from repo_doctor.tui.app import RepoDoctorApp
from repo_doctor.tui.screens.detail import DetailScreen
from repo_doctor.tui.screens.dialogs import ConfirmDialog
from repo_doctor.tui.screens.publish import PublishScreen
from repo_doctor.tui.widgets.pipeline import PipelineView
from tests.factory import RepoBuilder, git
from tests.sample import sample_result
from tests.test_publish import (
    BRANCH,
    GREEN,
    REPO_API,
    SUBJECT,
    TOKEN,
    fix_repo,
    mock_pr_state,
    pr_json,
    remote_branches,
    repo_json,
)
from tests.test_thread_results import run_after_close
from tests.tui_helpers import CONFIG, make_app, notes, screen_text, settle, wait_until

pytestmark = pytest.mark.usefixtures("allow_file")


def result_for(path: Path) -> Any:
    result = sample_result()
    result.repos[0].path = str(path)
    return result


async def open_detail(app: RepoDoctorApp, pilot: Any) -> PublishScreen:
    """Repo card → the Publishing fixes page (key p); waits for the status to load."""
    await pilot.pause()
    await pilot.press("enter")
    await pilot.pause()
    assert isinstance(app.screen, DetailScreen)
    await pilot.press("p")
    await settle(app, pilot)
    assert isinstance(app.screen, PublishScreen)
    return app.screen


async def confirm(app: RepoDoctorApp, pilot: Any) -> ConfirmDialog:
    """Waits for the dialog; checks that the default choice is Cancel."""
    await settle(app, pilot)
    await wait_until(pilot, lambda: isinstance(app.screen, ConfirmDialog), "confirmation dialog")
    dialog = app.screen
    assert isinstance(dialog, ConfirmDialog)
    assert app.focused is not None and app.focused.id == "cancel"
    return dialog


async def press_ok(app: RepoDoctorApp, pilot: Any) -> None:
    await pilot.press("tab", "enter")
    await settle(app, pilot)


async def test_push_cancel_then_confirm(tmp_path: Path) -> None:
    rb, bare = fix_repo(tmp_path)
    app = make_app(tmp_path, result=result_for(rb.path))
    async with app.run_test(size=(120, 40)) as pilot:
        await open_detail(app, pilot)
        await pilot.press("P")
        dialog = await confirm(app, pilot)
        assert BRANCH in str(dialog.body) and SUBJECT in str(dialog.body)
        await pilot.press("enter")  # Cancel
        await settle(app, pilot)
        assert isinstance(app.screen, PublishScreen)
        assert remote_branches(bare) == {"main"}
        await pilot.press("P")
        await confirm(app, pilot)
        await press_ok(app, pilot)
    assert remote_branches(bare) == {"main", BRANCH}


async def test_refusal_is_only_a_notification(tmp_path: Path) -> None:
    rb, _ = with_no_fix_branch(tmp_path)
    app = make_app(tmp_path, result=result_for(rb.path))
    async with app.run_test(size=(120, 40)) as pilot:
        await open_detail(app, pilot)
        await pilot.press("P")
        await settle(app, pilot)
        assert isinstance(app.screen, PublishScreen)  # no dialog
        assert any("has no fix branch" in n.message for n in notes(app))


def with_no_fix_branch(tmp_path: Path) -> tuple[RepoBuilder, Path]:
    from tests.factory import with_remote

    return with_remote(tmp_path)


async def test_local_merge_then_push_default(tmp_path: Path) -> None:
    rb, bare = fix_repo(tmp_path)
    app = make_app(tmp_path, result=result_for(rb.path))
    async with app.run_test(size=(120, 40)) as pilot:
        await open_detail(app, pilot)
        await pilot.press("L")
        dialog = await confirm(app, pilot)
        assert "fast-forward" in str(dialog.body) and "Nothing will be pushed" in str(dialog.body)
        await press_ok(app, pilot)
        assert rb.git("rev-parse", "main").strip() == rb.git("rev-parse", BRANCH).strip()
        await pilot.press("U")
        await confirm(app, pilot)
        await press_ok(app, pilot)
    assert git(bare, "rev-parse", "main").strip() == rb.git("rev-parse", "main").strip()


@respx.mock
async def test_create_pr_and_merge(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("RD_TEST_TOKEN", TOKEN)
    rb, _ = fix_repo(tmp_path)
    rb.git("remote", "set-url", "origin", "https://github.com/someone/proj.git")
    sha = rb.git("rev-parse", BRANCH).strip()
    rb.git("update-ref", f"refs/remotes/origin/{BRANCH}", sha)
    config = CONFIG.replace(
        'name = "github"\ntype = "github"',
        'name = "github"\ntype = "github"\ntoken_env = "RD_TEST_TOKEN"',
    )
    respx.get(REPO_API).respond(json=repo_json())
    respx.get(f"{REPO_API}/pulls").respond(json=[])
    created = respx.post(f"{REPO_API}/pulls").respond(201, json=pr_json(sha))
    app = make_app(tmp_path, config=config, result=result_for(rb.path))
    async with app.run_test(size=(120, 40)) as pilot:
        await open_detail(app, pilot)
        await pilot.press("C")
        dialog = await confirm(app, pilot)
        assert "github" in str(dialog.body) and SUBJECT in str(dialog.body)
        await press_ok(app, pilot)
        assert created.called
        # merge: the PR already exists, CI is running → only a notice; after green CI a dialog
        mock_pr_state(sha, checks=[{"status": "in_progress", "conclusion": None}])
        merged = respx.put(f"{REPO_API}/pulls/7/merge").respond(200, json={"merged": True})
        await pilot.press("M")
        await settle(app, pilot)
        assert isinstance(app.screen, PublishScreen)
        assert any("CI is still running" in n.message for n in notes(app))
        assert not merged.called
        detail = mock_pr_state(sha, checks=GREEN)
        # the preview and the check before writing see an open PR, only after the merge is it merged
        detail.side_effect = [
            httpx.Response(200, json=pr_json(sha)),
            httpx.Response(200, json=pr_json(sha)),
            *[httpx.Response(200, json=pr_json(sha, merged=True, state="closed"))] * 3,
        ]
        await pilot.press("M")
        await confirm(app, pilot)
        await press_ok(app, pilot)
        assert merged.called


def green_and_red(sha: str, *, pending: bool = False) -> None:
    mock_pr_state(
        sha,
        checks=[
            {"name": "test", "status": "completed", "conclusion": "success", "html_url": "u1"},
            {
                "name": "lint",
                "status": "in_progress" if pending else "completed",
                "conclusion": None if pending else "failure",
                "html_url": "https://github.com/someone/proj/runs/2",
            },
        ],
    )


def hosted_app(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, workflow: str | None = None
) -> tuple[RepoDoctorApp, str]:
    monkeypatch.setenv("RD_TEST_TOKEN", TOKEN)
    rb, _ = fix_repo(tmp_path)
    if (
        workflow is not None
    ):  # the workflow is committed in the fix branch, where `needs` is read from
        rb.git("checkout", "-q", BRANCH)
        rb.write(".github/workflows/ci.yml", workflow).commit("ci: workflow")
        rb.git("checkout", "-q", "main")
    rb.git("remote", "set-url", "origin", "https://github.com/someone/proj.git")
    sha = rb.git("rev-parse", BRANCH).strip()
    rb.git("update-ref", f"refs/remotes/origin/{BRANCH}", sha)
    config = CONFIG.replace(
        'name = "github"\ntype = "github"',
        'name = "github"\ntype = "github"\ntoken_env = "RD_TEST_TOKEN"',
    )
    respx.get(REPO_API).respond(json=repo_json())
    return make_app(tmp_path, config=config, result=result_for(rb.path)), sha


@respx.mock
async def test_page_shows_pr_ci_checks_and_why_merge_is_blocked(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    app, sha = hosted_app(tmp_path, monkeypatch)
    green_and_red(sha)
    async with app.run_test(size=(140, 40)) as pilot:
        await open_detail(app, pilot)
        text = screen_text(app)
        assert BRANCH in text and "#7 open" in text
        assert "failed 1 of 2 checks" in text
        assert "test" in text and "lint" in text
        assert "CI failed" in text  # the reason why merging is not possible
        # the M key only gives a notice, no dialog
        await pilot.press("M")
        await settle(app, pilot)
        assert isinstance(app.screen, PublishScreen)


@respx.mock
async def test_page_refreshes_itself_while_ci_runs(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    app, sha = hosted_app(tmp_path, monkeypatch)
    green_and_red(sha, pending=True)
    async with app.run_test(size=(140, 40)) as pilot:
        page = await open_detail(app, pilot)
        assert page.status is not None and page.status.ci is not None
        assert page.status.ci.state == "pending" and page._timer is not None
        assert "1 of 2 checks running" in screen_text(app)
        mock_pr_state(sha, checks=GREEN)
        await pilot.press("ctrl+r")  # manual refresh, without waiting for the timer
        await settle(app, pilot)
        assert page.status.ci is not None and str(page.status.ci.state) == "success"
        assert page._timer is None and "can be merged" in screen_text(app)


async def test_page_works_without_hosting_and_names_the_next_step(tmp_path: Path) -> None:
    rb, _ = fix_repo(tmp_path)
    app = make_app(tmp_path, result=result_for(rb.path))
    async with app.run_test(size=(140, 40)) as pilot:
        await open_detail(app, pilot)
        text = screen_text(app)
        assert "not on origin yet" in text and "does not belong to any configured host" in text
        await pilot.press("escape")
        assert isinstance(app.screen, DetailScreen)


WORKFLOW = """
name: CI
jobs:
  lint: {runs-on: x}
  test: {needs: lint}
  build: {needs: [test]}
"""


def mock_jobs(sha: str) -> None:
    mock_pr_state(sha, checks=[{"name": "lint", "status": "completed", "conclusion": "success"}])
    respx.get(f"{REPO_API}/actions/runs").respond(
        json={"workflow_runs": [{"id": 5, "name": "CI", "path": ".github/workflows/ci.yml"}]}
    )
    steps = [
        {"name": "Set up job", "number": 1, "status": "completed", "conclusion": "success"},
        {"name": "Run pytest", "number": 2, "status": "in_progress", "conclusion": None},
    ]
    respx.get(f"{REPO_API}/actions/runs/5/jobs").respond(
        json={
            "jobs": [
                {"name": "lint", "status": "completed", "conclusion": "success",
                 "html_url": "https://github.com/someone/proj/job/1"},
                {"name": "test", "status": "in_progress", "conclusion": None, "steps": steps,
                 "html_url": "https://github.com/someone/proj/job/2"},
                {"name": "build", "status": "queued", "conclusion": None},
            ]
        }
    )  # fmt: skip


@respx.mock
async def test_pipeline_view_shows_jobs_dependencies_and_steps(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    app, sha = hosted_app(tmp_path, monkeypatch, WORKFLOW)
    sha = Git(tmp_path / "infra-notes").rev_parse(f"refs/heads/{BRANCH}") or sha
    mock_jobs(sha)
    opened: list[str] = []

    def fake_open(url: str) -> bool:
        opened.append(url)
        return True

    monkeypatch.setattr("repo_doctor.tui.screens.publish.open_url", fake_open)
    async with app.run_test(size=(140, 40)) as pilot:
        page = await open_detail(app, pilot)
        await pilot.press("v")
        await settle(app, pilot)
        text = screen_text(app)
        assert page.show_pipeline and "lint" in text and "build" in text and "▶" in text
        assert "CI CHECKS" not in text  # the table is hidden
        view = page.query_one(PipelineView)
        graph = view.graphs[0]
        assert graph.title == "CI" and [[graph.jobs[i].name for i in c] for c in graph.columns] == [
            ["lint"], ["test"], ["build"],
        ]  # fmt: skip
        assert view.selected_job is not None and view.selected_job.name == "lint"
        await pilot.press("right")
        assert view.selected_job is not None and view.selected_job.name == "test"
        assert "Run pytest" not in screen_text(app)
        await pilot.press("enter")  # expands the steps
        await pilot.pause()
        assert "Run pytest" in screen_text(app) and "Set up job" in screen_text(app)
        await pilot.press("w")
        assert opened == ["https://github.com/someone/proj/job/2"]
        await pilot.press("v")
        assert not page.show_pipeline and "CI CHECKS" in screen_text(app)


def test_duration_and_fit_helpers() -> None:
    from datetime import UTC, datetime

    from repo_doctor.tui.widgets.pipeline import duration, elapsed, fit

    assert [duration(x) for x in (-3, 7, 75, 3725)] == ["0s", "7s", "1m 15s", "1h 02m"]
    t0 = datetime(2026, 11, 2, 10, tzinfo=UTC)
    assert elapsed(None, None, t0) == "" and elapsed(t0, t0.replace(minute=2), t0) == "2m 00s"
    assert fit("abcdef", 4) == "abc…" and fit("ab", 4) == "ab"


@respx.mock
async def test_pipeline_view_stages_long_edges_and_navigation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from repo_doctor.forges.base import CIJob, CIStep

    app, sha = hosted_app(tmp_path, monkeypatch)
    mock_pr_state(sha, checks=GREEN)
    async with app.run_test(size=(140, 40)) as pilot:
        page = await open_detail(app, pilot)
        await pilot.press("v")
        view = page.query_one(PipelineView)
        steps = [CIStep("krok A", "success"), CIStep("krok B", "cancelled")]
        view.set_jobs(
            [
                CIJob("a", "success", workflow="Pipeline #1", stage="check"),
                CIJob("b", "cancelled", workflow="Pipeline #1", stage="test", steps=steps),
                CIJob("c", "skipped", workflow="Pipeline #1", stage="test"),
                CIJob("d", "failure", workflow="Pipeline #1", stage="ship"),
                CIJob("e", "queued", workflow="Gitea", needs=["f", "x"]),
                CIJob("f", "running", workflow="Gitea", needs=["g"]),
                CIJob("g", "success", workflow="Gitea"),
                CIJob("h", "success", workflow="Gitea", needs=["e", "g"]),
            ]
        )
        await pilot.pause()
        text = screen_text(app)
        assert "check" in text and "ship" in text and "Pipeline #1" in text
        for key in ("j", "j", "right", "left", "down", "up", "k"):
            await pilot.press(key)
        assert view.selected_job is not None
        view.selected = (0, 1)
        await pilot.press("enter")  # a job with steps expands
        await pilot.pause()
        assert "krok B" in screen_text(app)
        view.selected = (0, 0)
        await pilot.press("enter")  # a job without steps does not expand
        await pilot.press("escape")
        assert isinstance(app.screen, DetailScreen)


@respx.mock
async def test_forge_supplied_names_cannot_inject_terminal_escapes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from repo_doctor.forges.base import CIJob
    from repo_doctor.tui.util import printable

    assert printable("a\x1b[31mb\x9bc\x07") == "a?[31mb?c?"
    app, sha = hosted_app(tmp_path, monkeypatch)
    mock_pr_state(sha, checks=GREEN)
    async with app.run_test(size=(140, 40)) as pilot:
        page = await open_detail(app, pilot)
        await pilot.press("v")
        page.query_one(PipelineView).set_jobs([CIJob("evil\x1b]0;x\x07job", "success")])
        await pilot.pause()
        text = screen_text(app)
        assert "\x1b" not in text and "\x07" not in text and "evil?]0;x?job" in text


async def test_publish_opens_from_dashboard(tmp_path: Path) -> None:
    """#219: p leads to Publishing fixes from the overview too, not only from the repo card."""
    rb, _bare = fix_repo(tmp_path)
    app = make_app(tmp_path, result=result_for(rb.path))
    async with app.run_test(size=(120, 40)) as pilot:
        await pilot.pause()
        await pilot.press("p")
        await settle(app, pilot)
        assert isinstance(app.screen, PublishScreen)


async def test_status_arriving_after_the_page_closed_is_only_remembered(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The status arrives only after the page is closed (Esc right after `p`): must not crash on missing widgets."""
    from repo_doctor import publish

    app = make_app(tmp_path)
    async with app.run_test(size=(140, 40)) as pilot:
        await pilot.pause()
        path = app.result.repos[0].path
        screen = PublishScreen(path)
        app.push_screen(screen)
        await pilot.pause()
        await app.workers.wait_for_complete()
        status = publish.PublishStatus(local_note="no fix branch")
        monkeypatch.setattr(publish, "publish_status", AsyncMock(return_value=status))
        # loading in a thread finishes only after the page is closed (formerly NoMatches: '#pub-head')
        body = getattr(PublishScreen.load, "__wrapped__")  # noqa: B009
        assert await run_after_close(app, pilot, screen, body) == []
        assert app.publish_cache[path] is status
