"""A finding marked as fixable whose fix cannot be made has a reason (#201)."""

from __future__ import annotations

from pathlib import Path

from repo_doctor.checks import get_check
from repo_doctor.fixes import plan_all
from repo_doctor.models import Finding
from tests.factory import RepoBuilder
from tests.helpers import ctx, run
from tests.tui_helpers import make_app


def _repo_with_remote(tmp: Path) -> RepoBuilder:
    rb = RepoBuilder.create(tmp / "r")
    rb.write("a.txt", "x\n").commit()
    rb.git("remote", "add", "origin", "https://git.example.ts.net/someone/proj.git")
    return rb


def test_prepush_with_foreign_hook_and_unsafe_precommit_is_not_fixable(tmp_path: Path) -> None:
    rb = _repo_with_remote(tmp_path)
    rb.write(".pre-commit-config.yaml", "repos: []\nci:\n  skip: []\n").commit()
    hook = rb.path / ".git" / "hooks" / "pre-push"
    hook.write_text("#!/bin/sh\nexit 0\n")  # own hook, but not executable
    (f,) = run("prepush-guard", rb.path)
    assert not f.fixable
    planned = plan_all(ctx(rb.path), [f.model_copy(update={"fixable": True})])
    assert planned.patches == []
    (blocked,) = planned.blocked
    assert any("your own hook" in r for r in blocked.reasons)
    assert any("repos is not the last key" in r for r in blocked.reasons)


def test_prepush_fixable_when_a_variant_is_offered(tmp_path: Path) -> None:
    rb = _repo_with_remote(tmp_path)
    (f,) = run("prepush-guard", rb.path)
    assert f.fixable


def test_email_exposure_with_noreply_already_set(tmp_path: Path) -> None:
    check = get_check("email-exposure")
    assert check is not None
    rb = _repo_with_remote(tmp_path)
    noreply = "1+user@users.noreply.github.com"
    rb.git("config", "user.email", noreply)
    finding = Finding(
        check_id="email-exposure",
        severity=check.severity,
        category=check.category,
        title="t",
        message="m",
        fixable=True,
        key="k",
        data={"noreply": noreply},
    )
    planned = plan_all(ctx(rb.path), [finding])
    assert planned.patches == []
    (blocked,) = planned.blocked
    assert noreply in blocked.reasons[0]


async def test_fix_screen_shows_blocked_reason(tmp_path: Path) -> None:
    from repo_doctor.fixes import Blocked
    from repo_doctor.tui.screens.fix import FixScreen

    app = make_app(tmp_path)
    async with app.run_test(size=(140, 40)) as pilot:
        await pilot.pause()
        repo = app.result.repos[0] if app.result else None
        assert repo is not None
        target = next(f for f in repo.findings if f.fixable)
        screen = FixScreen(repo.path)
        app.push_screen(screen)
        await pilot.pause()
        screen.workers.cancel_all()
        reason = "stays on a vulnerable version – edit by hand"
        screen._prepared(
            [], 0, "repo-doctor/fixes-x", [Blocked(target.check_id, [reason], [target])]
        )
        await pilot.pause()
        text = str(screen.query_one("#fix-header").render()) + "".join(
            str(o.prompt)
            for o in screen.query_one("#rx").options  # type: ignore[attr-defined]
        )
        assert (
            reason in text
            and "CANNOT BE FIXED AUTOMATICALLY" in text
            and "The fix cannot be made now" in text
        )
        assert not any(f.fixable for f in repo.findings if f.check_id == target.check_id)


def test_prepush_hook_symlink_is_not_read(tmp_path: Path) -> None:
    rb = _repo_with_remote(tmp_path)
    rb.write(".pre-commit-config.yaml", "repos: []\nci:\n  skip: []\n").commit()
    hook = rb.path / ".git" / "hooks" / "pre-push"
    hook.symlink_to("/dev/zero")  # reading would never finish
    (f,) = run("prepush-guard", rb.path)
    assert not f.fixable


async def test_prescription_variants_merge_note_and_what_happens(tmp_path: Path) -> None:
    """#217: one item per check, variant via `v`, merging fixes and the What happens block."""
    from repo_doctor.models import FileChange, LocalAction, Patch
    from repo_doctor.tui.screens.fix import FixScreen

    def gi(check: str, line: str) -> Patch:
        change = FileChange(path=".gitignore", action="append", content=line)
        return Patch(check_id=check, title=check, summary=f"+ {line}", changes=[change])

    shared = Patch(
        check_id="prepush-guard",
        title="into the repo via pre-commit",
        summary="hook in .pre-commit-config.yaml",
        variant="shared",
        changes=[FileChange(path=".pre-commit-config.yaml", action="create", content="x\n")],
    )
    local = Patch(
        check_id="prepush-guard",
        title="local only (.git/hooks)",
        summary="installs .git/hooks/pre-push",
        variant="local",
        local=[LocalAction(kind="hook", key="pre-push", value="#!/bin/sh\n", description="hook")],
    )
    app = make_app(tmp_path)
    async with app.run_test(size=(160, 44)) as pilot:
        await pilot.pause()
        repo = app.result.repos[0] if app.result else None
        assert repo is not None
        screen = FixScreen(repo.path)
        app.push_screen(screen)
        await pilot.pause()
        screen.workers.cancel_all()
        screen._prepared(
            [gi("gitignore-missing", ".env"), gi("env-committed", ".venv/"), shared, local],
            0,
            "repo-doctor/fixes-x",
        )
        await pilot.pause()
        assert screen.rows == ["gitignore-missing", "env-committed", "prepush-guard"]
        prompts = [
            " ".join(str(o.prompt).split())
            for o in screen.query_one("#rx").options  # type: ignore[attr-defined]
        ]
        assert "merged with the fix env-committed into one file" in prompts[0]
        assert "variant 1 of 2" in prompts[2] and "local only (.git/hooks)" in prompts[2]
        summary = str(screen.query_one("#rx-summary").render())
        assert "WHAT HAPPENS" in summary and "repo-doctor/fixes-x" in summary
        assert "merge only after green CI" in summary
        assert shared.key in (screen.selected or set())
        screen.query_one("#rx").highlighted = 2  # type: ignore[attr-defined]
        await pilot.press("v")
        await pilot.pause()
        assert local.key in (screen.selected or set()) and shared.key not in (
            screen.selected or set()
        )
        third = str(screen.query_one("#rx").options[2].prompt)  # type: ignore[attr-defined]
        assert "variant 2 of 2" in " ".join(third.split())
        assert "Nothing changes until you confirm" in str(app.status_message())
