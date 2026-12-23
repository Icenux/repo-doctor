"""Fix and carry through to merge: fix → push → PR → wait for CI → merge (#70).

It only chains existing steps from `fixes` and `publish`, so all their safeguards apply: no
force, only the fix branch is pushed, the state is re-checked before every write and **only
`publish.apply_merge` decides on a merge** – after green CI. Nothing new is written outside them.

The workflow stops at the first problem (CI failed, CI did not start, conflict, rejection by the
host, cancellation) and reports it via `emit`. The fix branch and PR remain, so they can be picked
up manually on the Publish page, or again with `publish_existing` – it skips steps already done.
The functions are synchronous (wrapping `asyncio.run`) and belong in a worker thread.
"""

from __future__ import annotations

import asyncio
import threading
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from datetime import date
from typing import Literal

import httpx

from repo_doctor import publish
from repo_doctor.config import Config
from repo_doctor.fixes import FixRefused, apply, unchanged_note
from repo_doctor.forges.base import CIStatus, PullRequestInfo
from repo_doctor.gitwrap import Git, GitError
from repo_doctor.httpclient import HttpError
from repo_doctor.masking import redact
from repo_doctor.models import Patch

POLL_SECONDS = 15.0  # how often to ask the host about CI
CI_GRACE_SECONDS = 90.0  # how long to wait for CI to appear at all after the PR is created
CI_TIMEOUT_SECONDS = 45 * 60.0  # longest wait for CI to finish
MERGEABLE_RETRIES = 8  # the host is still working out whether the PR can be merged

Level = Literal["info", "ok", "warn", "error"]
Kind = Literal[
    "healed",  # the fix branch was created
    "pushed",
    "pr",
    "waiting",  # progress (CI running) – not stored among notifications
    "merged",
    "nothing",  # done without publishing (local fixes only)
    "ci_failed",
    "no_ci",
    "timeout",
    "blocked",
    "cancelled",
    "refused",
]
# Events that end the workflow (successfully or by stopping).
FINAL: frozenset[Kind] = frozenset(
    {"merged", "nothing", "ci_failed", "no_ci", "timeout", "blocked", "cancelled", "refused"}
)


@dataclass
class Event:
    kind: Kind
    level: Level
    text: str
    url: str = ""

    @property
    def stored(self) -> bool:
        """Everything goes into notifications except the interim "waiting for CI"."""
        return self.kind != "waiting"

    @property
    def final(self) -> bool:
        return self.kind in FINAL


class Stop(Exception):
    """The workflow stops – treated as a result, not as a program error."""

    def __init__(self, event: Event) -> None:
        super().__init__(event.text)
        self.event = event


Sleep = Callable[[float], Awaitable[None]]


@dataclass
class Context:
    """Everything the workflow needs from outside (and what tests replace)."""

    emit: Callable[[Event], None]
    transport: httpx.AsyncBaseTransport | None = None
    cancel: threading.Event = field(default_factory=threading.Event)
    sleep: Sleep | None = None
    poll: float = POLL_SECONDS
    grace: float = CI_GRACE_SECONDS
    timeout: float = CI_TIMEOUT_SECONDS

    async def wait(self, seconds: float) -> None:
        """Wait in slices so the wait can be interrupted (app closing, cancellation)."""
        if self.sleep is not None:
            await self.sleep(seconds)
        else:
            left = seconds
            while left > 0 and not self.cancel.is_set():
                step = min(0.5, left)
                await asyncio.sleep(step)
                left -= step
        self.check_cancel()

    def check_cancel(self) -> None:
        if self.cancel.is_set():
            raise Stop(
                Event(
                    "cancelled",
                    "warn",
                    "Workflow interrupted. The fix branch and any PR remain – finish them on the Publish page.",
                )
            )


# ---------------------------------------------------------------------------- entry points


def heal_and_publish(
    git: Git, config: Config, patches: list[Patch], ctx: Context, *, today: date | None = None
) -> None:
    """Apply the selected fixes and carry them through push and PR to merge (result via `emit`)."""
    _run(_heal_and_publish(git, config, patches, ctx, today), ctx)


def publish_existing(git: Git, config: Config, ctx: Context, branch: str | None = None) -> None:
    """Carry an existing fix branch through (push, PR, CI, merge); skip steps already done."""
    _run(_publish_existing(git, config, ctx, branch), ctx)


def _run(coro: Awaitable[None], ctx: Context) -> None:
    try:
        asyncio.run(_guard(coro))
    except Stop as stop:
        ctx.emit(stop.event)


async def _guard(coro: Awaitable[None]) -> None:
    try:
        await coro
    except Stop:
        raise
    except publish.PublishRefused as err:
        raise Stop(Event("refused", "error", str(err))) from err
    except FixRefused as err:
        raise Stop(Event("refused", "error", str(err))) from err
    except GitError as err:
        raise Stop(Event("refused", "error", f"git failed: {err.stderr}")) from err
    except HttpError as err:
        raise Stop(
            Event("refused", "error", publish.describe_http_error(err, "working with the host"))
        ) from err
    except OSError as err:
        raise Stop(Event("refused", "error", str(err))) from err


async def _heal_and_publish(
    git: Git, config: Config, patches: list[Patch], ctx: Context, today: date | None
) -> None:
    ctx.check_cancel()
    hosting: publish.Hosting | None = None
    try:
        if any(p.changes for p in patches):
            # check the host before fixing, so a missing token does not leave a useless branch
            hosting = await publish.connect(
                git, config, publish.pick_remote(git, config), transport=ctx.transport
            )
        result = apply(git, patches, today=today)
        n = len(result.commits)
        note = unchanged_note(result)
        if result.branch is None:
            ctx.emit(
                Event(
                    "nothing",
                    "ok",
                    "Healing done, local changes in .git/ applied. Nothing to publish.",
                )
            )
            return
        ctx.emit(
            Event(
                "healed",
                "info",
                f"Branch {result.branch} created ({n} {_commits(n)})."
                + (f" {note}." if note else ""),
            )
        )
        if hosting is None:  # pragma: no cover - a branch is only created by file fixes
            raise Stop(Event("refused", "error", "No connection to the host."))
        await _chain(git, hosting, config, result.branch, ctx)
    finally:
        if hosting is not None:
            await hosting.aclose()


async def _publish_existing(git: Git, config: Config, ctx: Context, branch: str | None) -> None:
    ctx.check_cancel()
    name = publish.resolve_branch(git, branch)
    hosting = await publish.connect(
        git, config, publish.pick_remote(git, config), transport=ctx.transport
    )
    try:
        await _chain(git, hosting, config, name, ctx)
    finally:
        await hosting.aclose()


def _commits(n: int) -> str:
    return "commit" if n == 1 else "commits"


# ---------------------------------------------------------------------------- chain


async def _chain(
    git: Git, hosting: publish.Hosting, config: Config, branch: str, ctx: Context
) -> None:
    _push(git, hosting, config, branch, ctx)
    pr = await _ensure_pr(git, hosting, config, branch, ctx)
    if pr.state == "merged":
        ctx.emit(
            Event(
                "merged",
                "ok",
                f"PR #{pr.number} is already merged.",
                pr.url,
            )
        )
        return
    await _wait_and_merge(git, hosting, config, branch, ctx)


def _push(git: Git, hosting: publish.Hosting, config: Config, branch: str, ctx: Context) -> None:
    ctx.check_cancel()
    sha = git.rev_parse(f"refs/heads/{branch}")
    if git.rev_parse(f"refs/remotes/{hosting.remote}/{branch}") == sha:
        return  # already pushed
    plan = publish.plan_push(git, config, branch)
    publish.apply_push(git, plan, config)
    ctx.emit(
        Event(
            "pushed",
            "info",
            f"Branch {branch} pushed to {plan.remote}.",
        )
    )


async def _ensure_pr(
    git: Git, hosting: publish.Hosting, config: Config, branch: str, ctx: Context
) -> PullRequestInfo:
    ctx.check_cancel()
    existing = await hosting.forge.find_pr(hosting.repo, branch)
    if existing is not None and existing.state in ("open", "merged"):
        return existing
    plan = await publish.plan_pr(git, hosting, config, branch)
    pr = await publish.apply_pr(git, hosting, config, plan)
    ctx.emit(
        Event(
            "pr",
            "info",
            f"PR #{pr.number} created, waiting for CI.",
            pr.url,
        )
    )
    return pr


def _progress(ci: CIStatus) -> str:
    if not ci.checks:
        return "CI running…"
    done = sum(1 for c in ci.checks if c.state not in ("pending", "none", "unknown"))
    return f"CI running ({done}/{len(ci.checks)} checks)"


async def _wait_and_merge(
    git: Git, hosting: publish.Hosting, config: Config, branch: str, ctx: Context
) -> None:
    elapsed = 0.0
    mergeable_waits = 0
    last = ""
    while True:
        ctx.check_cancel()
        plan = await publish.plan_merge(git, hosting, config, branch)
        pr, ci = plan.pr, plan.ci
        state = ci.state
        if state == "failure":
            failed = [c.name for c in ci.checks if c.state == "failure"]
            detail = f" ({', '.join(failed[:5])})" if failed else ""
            raise Stop(
                Event(
                    "ci_failed",
                    "error",
                    f"CI of PR #{pr.number} failed{redact(detail)}. No merge, the PR stays open.",
                    pr.url,
                )
            )
        if state == "unknown":
            raise Stop(
                Event(
                    "blocked",
                    "warn",
                    "The CI status of PR #{number} cannot be determined ({why}) – merge manually if it is fine.".format(
                        number=pr.number, why=ci.note or "the token is not allowed to read it"
                    ),
                    pr.url,
                )
            )
        if state == "none" and elapsed >= ctx.grace:
            raise Stop(
                Event(
                    "no_ci",
                    "warn",
                    f"CI did not start for PR #{pr.number} (even after {int(ctx.grace)} s) – the workflow does not merge blindly. Merge by hand if you have no CI.",
                    pr.url,
                )
            )
        if state == "success":
            if plan.ready:
                await _merge(git, hosting, config, plan, ctx)
                return
            if pr.mergeable is None and mergeable_waits < MERGEABLE_RETRIES:
                mergeable_waits += 1
            else:
                raise Stop(
                    Event(
                        "blocked",
                        "warn",
                        "CI of PR #{number} is green, but it cannot be merged: {why}".format(
                            number=pr.number, why=" ".join(plan.blockers)
                        ),
                        pr.url,
                    )
                )
        text = _progress(ci) if state == "pending" else "Waiting for CI to start…"
        if state == "success":
            text = "CI is green, waiting for the host…"
        if text != last:
            last = text
            ctx.emit(Event("waiting", "info", text, pr.url))
        if elapsed >= ctx.timeout:
            raise Stop(
                Event(
                    "timeout",
                    "warn",
                    f"CI of PR #{pr.number} did not finish within {int(ctx.timeout // 60)} minutes – the workflow ends, the PR stays open.",
                    pr.url,
                )
            )
        await ctx.wait(ctx.poll)
        elapsed += ctx.poll


async def _merge(
    git: Git, hosting: publish.Hosting, config: Config, plan: publish.MergePlan, ctx: Context
) -> None:
    ctx.check_cancel()
    done = await publish.apply_merge(git, hosting, config, plan)
    if done.state == "merged":
        ctx.emit(
            Event(
                "merged",
                "ok",
                f"PR #{done.number} merged after green CI. Pull the changes in Sync.",
                done.url,
            )
        )
    else:
        ctx.emit(
            Event(
                "blocked",
                "warn",
                f"The host accepted the merge, but PR #{done.number} is not merged yet.",
                done.url,
            )
        )
