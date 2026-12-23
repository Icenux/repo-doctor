"""Sample states of the Publish fixes page (#218) for tests and snapshots – fixed times."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

from repo_doctor.forges.base import CICheck, CIJob, CIStatus, CIStep, PRState, PullRequestInfo
from repo_doctor.publish import CommitInfo, PublishStatus

BRANCH = "repo-doctor/fixes-2026-12-15"
T0 = datetime(2026, 12, 15, 10, 47, tzinfo=UTC)
STATES = ("before", "pending", "failure", "ready", "merged")


def _t(seconds: int) -> datetime:
    return T0 + timedelta(seconds=seconds)


def state(kind: str) -> PublishStatus:
    commits = [
        CommitInfo("a1b2c3d4e5", "chore(repo-doctor): .gitignore"),
        CommitInfo("b2c3d4e5f6", "chore(repo-doctor): stop tracking .env"),
        CommitInfo("c3d4e5f6a7", "chore(repo-doctor): pin actions to commit SHAs"),
    ]
    st = PublishStatus(
        branch=BRANCH,
        default="main",
        remote="origin",
        commits=commits,
        pushed=kind != "before",
        can_merge_local=True,
    )
    if kind == "before":
        return st
    pr_state: PRState = "merged" if kind == "merged" else "open"
    st.pr = PullRequestInfo(
        41, "https://github.com/someone/proj/pull/41", pr_state, "fixes", BRANCH, "main"
    )
    running = kind == "pending"
    last = "running" if running else "failure" if kind == "failure" else "success"
    steps = [
        CIStep("checkout", "success", _t(0), _t(2)),
        CIStep("install deps", "success", _t(2), _t(33)),
        CIStep("pytest --cov", last, _t(33), None if running else _t(90)),  # type: ignore[arg-type]
        CIStep("mypy", "queued" if running else "success"),
    ]
    jobs = [
        CIJob("lint, types, tests (py3.12)", "success", "https://github.com/someone/proj/job/1",
              "CI", started=_t(0), completed=_t(102)),
        CIJob("gitleaks", "success", "", "CI", started=_t(0), completed=_t(18)),
        CIJob("lint, types, tests (py3.13)", last, "https://github.com/someone/proj/job/3",  # type: ignore[arg-type]
              "CI", steps=steps, started=None if running else _t(0),
              completed=None if running else _t(95)),
    ]  # fmt: skip
    ci_state = "pending" if running else "failure" if kind == "failure" else "success"
    checks = [CICheck(j.name, "pending" if j.state == "running" else j.state) for j in jobs]  # type: ignore[arg-type]
    st.ci = CIStatus(ci_state, checks=checks, jobs=jobs, note="Status is from Actions runs.")  # type: ignore[arg-type]
    st.blockers = {"pending": ["CI is still running"], "failure": ["CI failed"]}.get(kind, [])
    return st
