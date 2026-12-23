"""Duplicate clones of the same repo across watched folders (`duplicate-clone`).

The check needs the results of all repos at once, so the scanner computes it after the scan
(`add_duplicate_findings`); the class in the registry exists for the docs, `explain`
and disabling. repo-doctor never deletes duplicates on its own – cleanup (via the trash) is
offered only for a clone without uncommitted and unpushed changes, and only after confirmation.
"""

from __future__ import annotations

from collections import defaultdict
from datetime import UTC, datetime
from pathlib import Path

from repo_doctor.checks.base import Check, RepoContext, register
from repo_doctor.models import Category, Finding, RepoResult, ScanResult, Severity

DUPLICATE_ID = "duplicate-clone"
# SSH over port 443 has its own hostname on hostings, but the repo is the same
HOST_ALIASES = {"ssh.github.com": "github.com", "altssh.gitlab.com": "gitlab.com"}


def remote_key(repo: RepoResult) -> str | None:
    """Normalised remote identity: `host/owner/repo` in lowercase (same for SSH and HTTPS).

    Takes `origin`, otherwise the first remote. Aliases from `~/.ssh/config` are already resolved
    by the scanner (`parse_remote` returns the real HostName), `.git` at the end of the path is
    removed.
    """
    remotes = sorted(repo.remotes, key=lambda r: (r.name != "origin", r.name))
    for remote in remotes:
        if remote.host and remote.owner_path:
            path = remote.owner_path.strip("/").removesuffix(".git")
            host = remote.host.lower().rstrip(".")
            return f"{HOST_ALIASES.get(host, host)}/{path.lower()}"
    return None


def group_key(repo: RepoResult) -> str | None:
    key = remote_key(repo)
    if key:
        return f"remote:{key}"
    if not repo.remotes and repo.state.root_commit:
        return f"root:{repo.state.root_commit}"
    return None


def _activity(repo: RepoResult) -> datetime:
    return repo.state.last_commit or datetime.min.replace(tzinfo=UTC)


def describe(repo: RepoResult) -> str:
    s = repo.state
    last = s.last_commit.strftime("%Y-%m-%d") if s.last_commit else "no commit"
    return "{path} · branch {branch} · last commit {last} · uncommitted {uncommitted} · unpushed {unpushed}".format(
        path=repo.path,
        branch=s.branch or "—",
        last=last,
        uncommitted=s.uncommitted,
        unpushed=s.unpushed,
    )


def is_safe_to_remove(repo: RepoResult) -> bool:
    # Without a remote unpushed commits cannot be counted → a copy without a remote is not offered for deletion.
    return (
        bool(repo.remotes)
        and repo.state.uncommitted == 0
        and repo.state.unpushed == 0
        and not repo.untrusted_owner
        and not repo.hosting_only
    )


def is_linked_worktree(repo: RepoResult) -> bool:
    """A worktree from `git worktree add` (`.git` is a file) – not a separate clone."""
    return (Path(repo.path).expanduser() / ".git").is_file()


def duplicate_groups(result: ScanResult) -> list[list[RepoResult]]:
    groups: dict[str, list[RepoResult]] = defaultdict(list)
    for repo in result.repos:
        if repo.untrusted_owner or repo.hosting_only or is_linked_worktree(repo):
            continue
        key = group_key(repo)
        if key:
            groups[key].append(repo)
    out = [sorted(g, key=_activity, reverse=True) for g in groups.values() if len(g) > 1]
    return sorted(out, key=lambda g: g[0].path)


def add_duplicate_findings(result: ScanResult) -> set[str]:
    """Add findings for duplicates. Returns the paths of repos that got a new finding."""
    check = DuplicateClone()
    touched: set[str] = set()
    for group in duplicate_groups(result):
        main = group[0]
        key = remote_key(main)
        what = f"the same remote {key}" if key else "the same root commit (no remote)"
        for repo in group:
            others = [r for r in group if r is not repo]
            if repo is main:
                advice = "main clone (most recent activity)"
            elif is_safe_to_remove(repo):
                advice = f"can be deleted after a check (the main one is {main.path})"
            elif not repo.remotes:
                advice = (
                    f"no remote – compare the history with {main.path} before deleting it by hand"
                )
            else:
                advice = f"has uncommitted or unpushed changes – move them to {main.path} first"
            repo.findings.append(
                check.finding(
                    "duplicate clone: {join} has {what} too · {advice}".format(
                        what=what, join=", ".join(o.path for o in others), advice=advice
                    ),
                    key=f"{key or main.state.root_commit}",
                    role="main" if repo is main else "duplicate",
                    main=main.path,
                    others=[o.path for o in others],
                    compare=[describe(r) for r in group],
                    removable="yes" if repo is not main and is_safe_to_remove(repo) else "no",
                )
            )
            touched.add(repo.path)
    return touched


@register
class DuplicateClone(Check):
    id = DUPLICATE_ID
    title = "Duplicate clone"
    severity = Severity.LOW
    category = Category.GIT

    def run(self, repo: RepoContext) -> list[Finding]:
        return []  # computed across repos in add_duplicate_findings
