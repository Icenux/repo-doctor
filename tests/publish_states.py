"""Ukázkové stavy stránky Odeslání oprav (#218) pro testy a snapshoty – pevné časy."""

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
        CommitInfo("b2c3d4e5f6", "chore(repo-doctor): přestat verzovat .env"),
        CommitInfo("c3d4e5f6a7", "chore(repo-doctor): připnout akce na SHA"),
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
        41, "https://github.com/nekdo/proj/pull/41", pr_state, "opravy", BRANCH, "main"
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
        CIJob("lint, types, tests (py3.12)", "success", "https://github.com/nekdo/proj/job/1",
              "CI", started=_t(0), completed=_t(102)),
        CIJob("gitleaks", "success", "", "CI", started=_t(0), completed=_t(18)),
        CIJob("lint, types, tests (py3.13)", last, "https://github.com/nekdo/proj/job/3",  # type: ignore[arg-type]
              "CI", steps=steps, started=None if running else _t(0),
              completed=None if running else _t(95)),
    ]  # fmt: skip
    ci_state = "pending" if running else "failure" if kind == "failure" else "success"
    checks = [CICheck(j.name, "pending" if j.state == "running" else j.state) for j in jobs]  # type: ignore[arg-type]
    st.ci = CIStatus(ci_state, checks=checks, jobs=jobs, note="Stav je z běhů Actions.")  # type: ignore[arg-type]
    st.blockers = {"pending": ["CI ještě běží"], "failure": ["CI selhala"]}.get(kind, [])
    return st
