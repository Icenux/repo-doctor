"""The Publishing fixes page as the path of a branch (#218): step cards, CI table, next step and
timeline. Pure functions over `PublishStatus` – they call nothing and change nothing; they are drawn by
`screens/publish.py`.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime
from typing import Literal

from repo_doctor import words
from repo_doctor.forges.base import CIJob, CIState, JobState
from repo_doctor.publish import PublishStatus
from repo_doctor.tui.widgets.pipeline import elapsed

State = Literal["done", "current", "todo", "fail", "off"]
MARKS: dict[State, str] = {"done": "✓", "current": "◌", "todo": "○", "fail": "✗", "off": "–"}
STEP_TITLES = ("PUSH", "PR", "CI", "MERGE", "SYNC")

Key = Callable[[str], str]  # action id → key (per the user's keymap)


@dataclass(frozen=True)
class Card:
    """One step on the branch's path: state, two lines of details and an action with a key."""

    title: str
    state: State
    detail: str
    detail2: str = ""
    action: str = ""  # action id in the keymap
    action_label: str = ""


def _ci_counts(st: PublishStatus) -> tuple[int, int, int, int]:
    """(done, running, failed, total) – from jobs, and if there are none, from checks."""
    ci = st.ci
    if ci is None:
        return 0, 0, 0, 0
    if ci.jobs:
        states = [j.state for j in ci.jobs]
        done = sum(1 for s in states if s in ("success", "skipped"))
        bad = sum(1 for s in states if s in ("failure", "cancelled"))
        running = len(states) - done - bad
    else:
        done = sum(1 for c in ci.checks if c.state == "success")
        bad = sum(1 for c in ci.checks if c.state == "failure")
        running = sum(1 for c in ci.checks if c.state == "pending")
    return done, running, bad, done + running + bad


def _local_cards(st: PublishStatus) -> list[Card]:
    """Repo without a remote (#230): push, PR, CI and sync are not possible, only a local merge is next."""
    push_t, pr_t, ci_t, merge_t, sync_t = (t for t in STEP_TITLES)
    default = st.default or "main"
    if st.can_merge_local:
        merge = Card(
            merge_t,
            "current",
            f"locally into {default}",
            "fast-forward, no hosting",
            "publish_merge_local",
            "local merge",
        )
    else:
        merge = Card(
            merge_t,
            "fail",
            "local merge not possible now",
            st.merge_local_note or "see on the right",
        )
    return [
        Card(push_t, "off", "the repo has no remote – push is not possible"),
        Card(pr_t, "off", "no PR/MR without a remote"),
        Card(ci_t, "off", "nothing to watch without a PR/MR"),
        merge,
        Card(sync_t, "off", "nothing to pull without a remote"),
    ]


def cards(st: PublishStatus) -> list[Card]:
    """Five steps: Push, PR, CI, Merge, Sync."""
    if st.local_only:
        return _local_cards(st)
    push_t, pr_t, ci_t, merge_t, sync_t = (t for t in STEP_TITLES)
    default = st.default or "main"
    pr, ci = st.pr, st.ci
    merged = pr is not None and pr.state == "merged"

    if st.pushed is None:
        push = Card(push_t, "off", "the repo has no remote – push is not possible")
    elif st.pushed or merged:
        push = Card(push_t, "done", f"pushed to {st.remote}", "no force")
    else:
        push = Card(
            push_t,
            "current",
            f"not on {st.remote} yet",
            "with a secrets check",
            "publish_push",
            "push",
        )

    if pr is None:
        if st.hosting_note and st.pushed:
            pr_card = Card(pr_t, "off", "hosting state is unknown")
        elif not st.pushed:
            pr_card = Card(pr_t, "todo", "push the branch first")
        else:
            pr_card = Card(pr_t, "current", "no PR/MR yet", "", "publish_pr", "create")
    else:
        label = {"open": "open", "merged": "merged", "closed": "closed"}[pr.state]
        pr_card = Card(
            pr_t,
            "fail" if pr.state == "closed" else "done",
            f"#{pr.number} {label}",
            f"{pr.base_branch or default} ← {pr.head_branch or st.branch or ''}",
            "publish_open_web",
            "web",
        )

    done, running, bad, total = _ci_counts(st)
    ci_state: CIState | None = ci.state if ci is not None else None
    if ci is None:
        ci_card = Card(ci_t, "todo", "nothing to watch without a PR/MR")
    elif ci_state == "success":
        ci_card = Card(
            ci_t,
            "done",
            f"passed ({words.checks(total)})" if total else "passed",
            "",
            "publish_view",
            "job graph",
        )
    elif ci_state == "failure":
        ci_card = Card(
            ci_t,
            "fail",
            f"failed {bad} of {total} checks" if total else "failed",
            "",
            "publish_view",
            "job graph",
        )
    elif ci_state == "pending":
        ci_card = Card(
            ci_t,
            "current",
            f"{running} of {total} checks running" if total else "running",
            f"{done} of {total} done" if total else "",
            "publish_view",
            "job graph",
        )
    elif ci_state == "none":
        ci_card = Card(ci_t, "off", "no CI has run")
    else:
        ci_card = Card(
            ci_t,
            "off",
            "status cannot be determined: {why}".format(
                why=ci.note or "the token is not allowed to read it"
            ),
        )

    if pr is None:
        merge = Card(merge_t, "todo", "first a PR/MR and green CI")
    elif merged:
        merge = Card(merge_t, "done", "done – the PR is merged")
    elif pr.state == "closed":
        merge = Card(merge_t, "fail", "The PR/MR is closed")
    elif st.can_merge:
        merge = Card(
            merge_t,
            "current",
            "can be merged, CI is green",
            "never force",
            "publish_merge",
            "merge",
        )
    else:
        why = st.blockers[0] if st.blockers else "waiting for green CI"
        merge = Card(merge_t, "todo", "cannot be merged yet:", why, "publish_merge", "merge")

    sync = Card(
        sync_t,
        "current" if merged else "todo",
        f"pull {default} after merge",
        "restores files on disk",
        "screen_sync",
        "sync",
    )
    return [push, pr_card, ci_card, merge, sync]


def current(items: list[Card]) -> int | None:
    """The step we are at now: the failed one, otherwise the first "next"."""
    for state in ("fail", "current"):
        for i, card in enumerate(items):
            if card.state == state:
                return i
    return None


# ---------------------------------------------------------------------------- tabulka CI

JOB_LABELS: dict[JobState, tuple[str, str]] = {
    "success": ("✓", "passed"),
    "failure": ("✗", "failed"),
    "running": ("◌", "running"),
    "queued": ("○", "queued"),
    "skipped": ("⊘", "skipped"),
    "cancelled": ("⊘", "cancelled"),
}
CHECK_LABELS: dict[CIState, tuple[str, str]] = {
    "success": ("✓", "passed"),
    "failure": ("✗", "failed"),
    "pending": ("◌", "running"),
    "none": ("–", "none"),
    "unknown": ("?", "unknown"),
}


def job_note(job: CIJob) -> str:
    """Note for a job: for a running or failed one the current step ("step 4/6 · pytest")."""
    if not job.steps:
        return ""
    want: tuple[JobState, ...] = ("failure",) if job.state == "failure" else ("running", "queued")
    for i, step in enumerate(job.steps, 1):
        if step.state in want:
            return f"step {i}/{len(job.steps)} · {step.name}"
    return ""


def ci_title(st: PublishStatus) -> str:
    done, running, bad, _total = _ci_counts(st)
    return f"CI CHECKS · {done} done · {running} running · {bad} failed"


def job_duration(job: CIJob, now: datetime) -> str:
    return elapsed(job.started, job.completed, now)


# ---------------------------------------------------------------------------- next step


def next_step(st: PublishStatus, key: Key) -> list[tuple[str, str]]:
    """Block on the right: [(heading, text)] – what now, what to do if CI fails and how not to wait."""
    default = st.default or "main"
    if st.branch is None:
        return [
            ("NEXT STEP", st.local_note or "There is no fix branch yet – the treatment creates it.")
        ]
    pr, ci = st.pr, st.ci
    out: list[tuple[str, str]] = []
    if pr is not None and pr.state == "merged":
        now = "Pull {default} in Sync ({key}). Files the fix stopped tracking are restored along the way.".format(
            default=default, key=key("screen_sync")
        )
    elif pr is not None and pr.state == "closed":
        now = "The PR is closed – nothing is merged. The fix branch stays local."
    elif st.pushed is False:
        now = "Send the branch to {remote} ({key}). New commits are checked for secrets before sending.".format(
            remote=st.remote, key=key("publish_push")
        )
    elif st.local_only:
        now = (
            "The repo has no remote. You can only merge the fix locally ({key}).".format(
                key=key("publish_merge_local")
            )
            if st.can_merge_local
            else "The repo has no remote and a local merge is not possible right now: {why}".format(
                why=st.merge_local_note or "reason unknown"
            )
        )
    elif pr is None:
        now = (
            f"The hosting state is unknown: {st.hosting_note}"
            if st.hosting_note
            else "Create the PR/MR ({key}). The description is filled from the fix commits.".format(
                key=key("publish_pr")
            )
        )
    elif ci is not None and ci.state == "pending":
        now = "Nothing now – waiting for CI. When it passes, press {key}. The branch SHA is sent to the hosting, so the merge fails if the branch changed in the meantime.".format(
            key=key("publish_merge")
        )
    elif ci is not None and ci.state == "failure":
        now = "CI failed. Expand the job steps (⏎) or open it on the web ({key}), fix the error in the fix branch and send it again.".format(
            key=key("publish_open_web")
        )
    elif st.can_merge:
        now = "Merge the PR ({key}). The merge changes {default} on the hosting; it can only be undone with a revert commit.".format(
            key=key("publish_merge"), default=default
        )
    else:
        now = "Merge is not possible yet: {why}".format(
            why="; ".join(st.blockers) or "waiting for green CI"
        )
    out.append(("NEXT STEP", now))
    if pr is not None and pr.state == "open":
        out.append(
            (
                "IF CI FAILS",
                "You will see it in red here and in “Running and waiting” on the Dashboard. The branch and PR stay, nothing is merged.",
            )
        )
    if not st.local_only and (pr is None or pr.state == "open"):
        lines = [
            "{key} carries push, PR and merge through in the background after green CI".format(
                key=key("publish_auto")
            )
        ]
        if st.can_merge_local:
            lines.append(
                "{key} local merge (fast-forward), without the hosting".format(
                    key=key("publish_merge_local")
                )
            )
        out.append(("DON'T WANT TO WAIT", "\n".join(lines)))
    if st.default_ahead and st.remote is not None:
        out.append(
            (
                "DEFAULT BRANCH",
                "{default} has {commits} that are not on {remote} – send it ({key}).".format(
                    default=default,
                    commits=words.commits(st.default_ahead),
                    remote=st.remote,
                    key=key("publish_push_default"),
                ),
            )
        )
    return out


def timeline(st: PublishStatus) -> list[tuple[str, State, str]]:
    """What already happened and what comes next: [(time, state, text)]; time only where we know it."""
    if st.branch is None:
        return []
    push, pr, ci, merge, _sync = (c.state for c in cards(st))
    n = len(st.commits)
    out: list[tuple[str, State, str]] = [("", "done", f"treatment: branch with {words.commits(n)}")]
    if st.local_only:
        out.append(("", "off", "push – the repo has no remote"))
        out.append(
            (
                "",
                "todo" if merge == "current" else merge,
                "local merge into {default}".format(default=st.default or "main"),
            )
        )
        return out
    out.append(
        ("", push if push != "current" else "todo", f"push to {st.remote}")
        if st.remote
        else ("", "off", "push – the repo has no remote")
    )
    out.append(
        ("", pr, f"PR #{st.pr.number} created") if st.pr is not None else ("", "todo", "PR/MR")
    )
    started = [j.started for j in (st.ci.jobs if st.ci else []) if j.started]
    when = min(started).astimezone().strftime("%H:%M") if started else ""
    total = _ci_counts(st)[3]
    ci_text = f"CI started · {words.checks(total)}" if total else "CI"
    out.append((when, ci, ci_text))
    out.append(("", merge if merge != "current" else "todo", "merge on the hosting"))
    out.append(
        (
            "",
            "todo",
            "sync: {default} pulled, files restored".format(default=st.default or "main"),
        )
    )
    return out


def status_text(st: PublishStatus, refresh_seconds: int) -> str:
    """Status line: what is happening right now (only while waiting for CI)."""
    if st.pr is None or st.ci is None or st.ci.state != "pending":
        return ""
    return f"Waiting for CI on PR #{st.pr.number} · refreshing every {refresh_seconds} s. Merge is offered once all checks are green."
