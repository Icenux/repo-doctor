"""What the user should do next with a repo (#215): the "Next step" column, "What now" and "Running and waiting".

Pure functions over what the TUI already knows: the scan result, running workflows, fix branches
(`FixBranch`, loaded in a thread) and the last state from the Publishing fixes page. They call neither git
nor the network, so they can be computed on every redraw.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from typing import TYPE_CHECKING, Literal

from repo_doctor.models import RepoResult
from repo_doctor.words import plural

if TYPE_CHECKING:
    from repo_doctor.publish import PublishStatus

SECRET_CHECKS = frozenset({"secrets-tree", "secrets-history", "env-committed"})

Level = Literal["high", "med", "ok", "accent", "muted"]


@dataclass(frozen=True)
class FixBranch:
    """Newest fix branch of the repo: name and whether it is on the remote in the same form."""

    name: str
    pushed: bool | None  # None = the repo has no remote


@dataclass(frozen=True)
class Step:
    """Next step: key (action id from the keymap, or none) and text."""

    action: str | None
    text: str
    level: Level = "muted"


@dataclass(frozen=True)
class Waiting:
    """Item of the "Running and waiting" block: repo, mark, what is happening."""

    path: str
    name: str
    mark: str
    text: str
    level: Level
    kind: Literal["live", "failed", "push", "ci", "merge"]


def is_secret(check_id: str) -> bool:
    return check_id in SECRET_CHECKS


def fix_summary(repo: RepoResult) -> tuple[int, int, int]:
    """(fixable automatically, secrets by hand, others by hand)."""
    fixable = secrets = manual = 0
    for f in repo.findings:
        if f.fixable:
            fixable += 1
        elif is_secret(f.check_id):
            secrets += 1
        else:
            manual += 1
    return fixable, secrets, manual


def fixes_text(n: int) -> str:
    return plural(n, "{n} fix", "{n} fixes").format(n=n)


def secrets_text(n: int) -> str:
    return plural(n, "{n} secret by hand", "{n} secrets by hand").format(n=n)


def manual_text(n: int) -> str:
    return plural(n, "{n} finding by hand", "{n} findings by hand").format(n=n)


def _failed_checks(status: PublishStatus) -> str:
    assert status.ci is not None  # noqa: S101 - called only with a CI state
    names = [c.name for c in status.ci.checks if c.state == "failure"]
    return ", ".join(names[:2]) + ("…" if len(names) > 2 else "")


def publish_step(
    status: PublishStatus | None, branch: FixBranch | None
) -> tuple[str, Level, str] | None:
    """Where the fix is on its way out: (text, level, kind), or None when there is no fix branch."""
    if status is not None and status.pr is not None and status.pr.state == "open":
        ci = status.ci
        if ci is not None and ci.state == "failure":
            failed = _failed_checks(status)
            text = f"CI failed ({failed})" if failed else "CI failed"
            return text, "high", "failed"
        if ci is not None and ci.state == "pending":
            return f"PR #{status.pr.number} waiting for CI", "med", "ci"
        return f"PR #{status.pr.number} ready to merge", "ok", "merge"
    if branch is None:
        return None
    if branch.pushed is False:
        return "branch waiting for push", "med", "push"
    if branch.pushed is None:
        return "branch waiting for a local merge", "med", "merge"
    return "branch is on the remote, create a PR", "med", "merge"


def next_step(
    repo: RepoResult,
    *,
    live: str | None = None,
    branch: FixBranch | None = None,
    status: PublishStatus | None = None,
    fix_key: str = "f",
) -> Step:
    """The one step that moves the repo forward most: running fix → publishing → treatment → card."""
    if repo.hosting_only:
        return Step("screen_remote", "clone (remote repos)", "muted")
    if live is not None:
        return Step("publish_open", f"⟳ {live}", "accent")
    sent = publish_step(status, branch)
    if sent is not None:
        text, level, _kind = sent
        return Step("publish_open", f"publishing · {text}", level)
    fixable, secrets, manual = fix_summary(repo)
    if fixable:
        if repo.state.uncommitted:
            return Step(None, f"commit changes, then {fix_key} treatment", "med")
        parts = [fixes_text(fixable)]
        if secrets:
            parts.append(secrets_text(secrets))
        tone: Level = "high" if secrets else "accent"
        return Step("open_fix", "treatment · {what}".format(what=", ".join(parts)), tone)
    if secrets:
        return Step("open_card", f"card · {secrets_text(secrets)}", "high")
    if manual:
        return Step("open_card", f"card · {manual_text(manual)}", "muted")
    return Step(None, "nothing to do", "ok")


def waiting(
    repos: list[RepoResult],
    live: Mapping[str, str],
    branches: Mapping[str, FixBranch],
    statuses: Mapping[str, PublishStatus],
) -> list[Waiting]:
    """What is running and what waits for the user: running workflows, failed CI, unpushed branches, PRs."""
    out: list[Waiting] = []
    for r in repos:
        if r.path in live:
            out.append(Waiting(r.path, r.name, "⟳", live[r.path], "accent", "live"))
            continue
        sent = publish_step(statuses.get(r.path), branches.get(r.path))
        if sent is None:
            continue
        text, level, kind = sent
        mark = {"failed": "!", "push": "↑", "ci": "⟳", "merge": "✓"}.get(kind, "·")
        out.append(Waiting(r.path, r.name, mark, text, level, kind))  # type: ignore[arg-type]
    # a running workflow of a repo that is not in the scan results (it dropped out of the selection meanwhile)
    known = {r.path for r in repos}
    for path, text in live.items():
        if path not in known:
            name = path.rstrip("/").rsplit("/", 1)[-1] or path
            out.append(Waiting(path, name, "⟳", text, "accent", "live"))
    order = {"failed": 0, "live": 1, "ci": 2, "push": 3, "merge": 4}
    out.sort(key=lambda w: (order[w.kind], w.name.lower()))
    return out


# labels of the "What now" summary (#215): item kind → singular and plural form
NOW_FORMS: dict[str, tuple[str, str]] = {
    "secrets": ("{n} repo with a secret", "{n} repos with a secret"),
    "live": ("{n} fix running", "{n} fixes running"),
    "failed": ("{n} CI run failed", "{n} CI runs failed"),
    "push": ("{n} branch waiting for push", "{n} branches waiting for push"),
    "ci": ("{n} PR waiting for CI", "{n} PRs waiting for CI"),
    "merge": ("{n} fix waiting for merge", "{n} fixes waiting for merge"),
}


def now_counts(repos: list[RepoResult], items: list[Waiting]) -> list[tuple[str, int]]:
    """Summary for "What now": [(kind, count)] in order of urgency, non-zero only."""
    counts = {
        "secrets": sum(1 for r in repos if any(is_secret(f.check_id) for f in r.findings)),
    }
    for w in items:
        counts[w.kind] = counts.get(w.kind, 0) + 1
    order = ["secrets", "failed", "live", "push", "ci", "merge"]
    return [(k, counts[k]) for k in order if counts.get(k)]


def now_label(kind: str, n: int) -> str:
    one, many = NOW_FORMS[kind]
    return plural(n, one, many).format(n=n)
