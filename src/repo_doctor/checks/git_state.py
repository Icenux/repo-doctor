"""Git state checks. They only read local data and never delete or fetch anything."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

from repo_doctor import words
from repo_doctor.checks.base import Check, RepoContext, register
from repo_doctor.models import Category, Finding, Severity


def _age_days(ts: int, now: datetime) -> int:
    return int((now - datetime.fromtimestamp(ts, UTC)) / timedelta(days=1))


@register
class Uncommitted(Check):
    id = "uncommitted"
    local_only = True
    title = "Uncommitted changes"
    severity = Severity.LOW
    category = Category.GIT

    def run(self, repo: RepoContext) -> list[Finding]:
        st = repo.status
        if st.dirty == 0:
            return []
        # "label: number" avoids number agreement ("1 untracked files")
        parts = []
        if st.modified or st.staged:
            parts.append(f"modified: {st.modified + st.staged}")
        if st.untracked:
            parts.append(f"untracked: {st.untracked}")
        if st.conflicted:
            parts.append(f"conflicted: {st.conflicted}")
        return [
            self.finding(
                "Uncommitted files – {join}".format(join=", ".join(parts)),
                key="uncommitted",
                count=st.dirty,
                files=list(st.paths[:20]),
            )
        ]


# The finding fingerprint (allowlist) used to be derived from the original Czech message – the
# key keeps that text verbatim so the fingerprint of already allowed findings does not change.
NO_REMOTE_KEY = "Repozitář nemá žádný remote – commity existují jen na tomto disku."


NO_REMOTE_MEDIUM_FROM = 20  # from this many commits on, a repo without a remote is MEDIUM


@register
class NoRemote(Check):
    id = "no-remote"
    local_only = True
    title = "Repo without a remote (no backup)"
    severity = Severity.MEDIUM
    category = Category.GIT

    def run(self, repo: RepoContext) -> list[Finding]:
        if repo.remotes or repo.git.remotes():
            return []
        if repo.head is None:
            return []  # an empty repo has nothing to back up
        # a small new repo without a backup is minor, a repo with more work is not (#197)
        commits = repo.git.commit_count()
        return [
            self.finding(
                "The repository has no remote – the commits exist only on this disk.",
                key=NO_REMOTE_KEY,
                severity=Severity.MEDIUM if commits >= NO_REMOTE_MEDIUM_FROM else Severity.LOW,
                commits=commits,
            )
        ]


@register
class Unpushed(Check):
    id = "unpushed"
    local_only = True
    title = "Unpushed commits"
    severity = Severity.MEDIUM
    category = Category.GIT

    def run(self, repo: RepoContext) -> list[Finding]:
        if not repo.git.remotes():
            return []  # handled by no-remote
        findings = []
        for b in repo.git.branches():
            if b.upstream and not b.upstream_gone:
                count = b.ahead
            else:
                count = repo.git.count_not_on_remotes(b.name)
            if count:
                where = (
                    f"ahead of {b.upstream}"
                    if b.upstream and not b.upstream_gone
                    else "on no remote"
                )
                findings.append(
                    self.finding(
                        f"branch {b.name}: {words.commits(count)} {where}",
                        key=b.name,
                        branch=b.name,
                        count=count,
                    )
                )
        return findings


@register
class StaleBranches(Check):
    id = "stale-branches"
    local_only = True
    title = "Stale local branches"
    severity = Severity.LOW
    category = Category.GIT

    def run(self, repo: RepoContext) -> list[Finding]:
        default = repo.default_branch
        current = repo.git.current_branch()
        limit = repo.config.limits.stale_branch_days
        target = default
        if default and not repo.git.ref_exists(f"refs/heads/{default}"):
            remote_ref = next(
                (
                    f"{r}/{default}"
                    for r in repo.git.remotes()
                    if repo.git.ref_exists(f"refs/remotes/{r}/{default}")
                ),
                None,
            )
            target = remote_ref
        merged = set(repo.git.merged_branches(target)) if target else set()
        default_sha = (
            repo.git.run(
                "rev-parse", "--verify", "--quiet", "--end-of-options", target, check=False
            ).strip()
            if target
            else ""
        )
        findings = []
        for b in repo.git.branches():
            if b.name in {default, current}:
                continue
            age = _age_days(b.committer_ts, repo.now)
            reasons = []
            if (
                b.name in merged and b.sha != default_sha
            ):  # a fresh branch without its own commits is not "stale"
                reasons.append(f"merged into {default}")
            if age > limit:
                reasons.append(f"no commit for {age} days")
            if reasons:
                findings.append(
                    self.finding(
                        f"{b.name}: {', '.join(reasons)}", key=b.name, branch=b.name, age_days=age
                    )
                )
        return findings


@register
class Stashes(Check):
    id = "stashes"
    local_only = True
    title = "Forgotten stashes"
    severity = Severity.LOW
    category = Category.GIT

    def run(self, repo: RepoContext) -> list[Finding]:
        limit = repo.config.limits.stash_days
        findings = []
        for s in repo.git.stashes():
            age = _age_days(s.timestamp, repo.now)
            if age > limit:
                findings.append(
                    self.finding(
                        f"{s.ref} ({age} days): {s.message[:80]}",
                        key=s.message,
                        age_days=age,
                    )
                )
        return findings


@register
class DetachedHead(Check):
    id = "detached-head"
    local_only = True
    title = "Detached HEAD"
    severity = Severity.LOW
    category = Category.GIT

    def run(self, repo: RepoContext) -> list[Finding]:
        if repo.git.is_detached():
            head = repo.head or ""
            return [
                self.finding(
                    f"HEAD points directly at commit {head[:7]}, not at a branch.",
                    key="detached",
                )
            ]
        return []


@register
class DefaultBranchBehind(Check):
    id = "default-branch-behind"
    local_only = True
    title = "Default branch is behind the remote"
    severity = Severity.LOW
    category = Category.GIT

    def run(self, repo: RepoContext) -> list[Finding]:
        default = repo.default_branch
        if not default:
            return []
        branch = next((b for b in repo.git.branches() if b.name == default), None)
        if branch is None or not branch.upstream or branch.upstream_gone:
            return []
        if branch.behind:
            return [
                self.finding(
                    f"{default} is {words.commits(branch.behind)} behind {branch.upstream} (as of the last fetch; for the current state scan with --fetch).",
                    key=default,
                    count=branch.behind,
                )
            ]
        return []
