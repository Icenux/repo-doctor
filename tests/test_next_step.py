"""The next step of a repo, "What now" and "Running and waiting" on the overview (#215)."""

from __future__ import annotations

from repo_doctor.forges.base import CICheck, CIStatus, PullRequestInfo
from repo_doctor.models import RepoResult
from repo_doctor.publish import PublishStatus
from repo_doctor.tui.next_step import (
    FixBranch,
    fix_summary,
    next_step,
    now_counts,
    now_label,
    waiting,
)
from tests.sample import F, repo


def _secret_repo(uncommitted: int = 0) -> RepoResult:
    return repo(
        "payments",
        "projects",
        [
            F("secrets-tree", "GitHub token in deploy.sh:2", fixable=False),
            F("license-missing", "missing LICENSE", fixable=True),
            F("precommit-missing", "missing pre-commit", fixable=True),
            F("forge-ci-failing", "CI on main failed", fixable=False),
        ],
        uncommitted=uncommitted,
    )


def _status(ci: str, *, failed: tuple[str, ...] = ()) -> PublishStatus:
    checks = [CICheck(name, "failure") for name in failed]
    return PublishStatus(
        branch="repo-doctor/fixes-2026-12-15",
        remote="origin",
        pushed=True,
        pr=PullRequestInfo(number=41, url="https://git.example.ts.net/pr/41", state="open"),
        ci=CIStatus(state=ci, checks=checks),  # type: ignore[arg-type]
    )


def test_fix_summary_splits_fixable_secrets_and_manual() -> None:
    assert fix_summary(_secret_repo()) == (2, 1, 1)


def test_next_step_heal_with_manual_secrets() -> None:
    step = next_step(_secret_repo())
    assert step.action == "open_fix"
    assert step.text == "treatment · 2 fixes, 1 secret by hand"
    assert step.level == "high"


def test_next_step_commit_first_when_dirty() -> None:
    step = next_step(_secret_repo(uncommitted=3), fix_key="f")
    assert step.action is None and step.text == "commit changes, then f treatment"


def test_next_step_manual_only_and_clean() -> None:
    manual = repo("notes", "projects", [F("forge-ci-failing", "CI failed", fixable=False)])
    assert next_step(manual).text == "card · 1 finding by hand"
    clean = repo("web", "projects", [])
    assert next_step(clean).text == "nothing to do" and next_step(clean).action is None


def test_next_step_publish_states_take_priority() -> None:
    r = _secret_repo()
    branch = FixBranch("repo-doctor/fixes-2026-12-15", pushed=False)
    assert next_step(r, branch=branch).text == "publishing · branch waiting for push"
    pending = next_step(r, status=_status("pending"))
    assert pending.action == "publish_open" and pending.text == "publishing · PR #41 waiting for CI"
    failed = next_step(r, status=_status("failure", failed=("lint",)))
    assert failed.text == "publishing · CI failed (lint)" and failed.level == "high"
    live = next_step(r, live="waiting for CI", status=_status("failure"))
    assert live.text == "⟳ waiting for CI"


def test_waiting_and_now_counts() -> None:
    a = _secret_repo()
    b = repo("web-shop", "projects", [])
    c = repo("infra", "work", [])
    d = repo("notes", "work", [], forge=None)
    repos = [a, b, c, d]
    items = waiting(
        repos,
        live={b.path: "waiting for CI"},
        branches={
            d.path: FixBranch("repo-doctor/fixes-1", pushed=None),
            a.path: FixBranch("x", False),
        },
        statuses={c.path: _status("failure", failed=("lint",))},
    )
    assert [(w.name, w.kind) for w in items] == [
        ("infra", "failed"),
        ("web-shop", "live"),
        ("payments", "push"),
        ("notes", "merge"),
    ]
    counts = now_counts(repos, items)
    assert counts == [("secrets", 1), ("failed", 1), ("live", 1), ("push", 1), ("merge", 1)]
    assert now_label("push", 2) == "2 branches waiting for push"
    assert now_label("secrets", 5) == "5 repos with a secret"
