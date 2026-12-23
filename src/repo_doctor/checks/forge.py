"""Checks over data from the connected hosting. They do not use the network – the scanner prepares the data in advance."""

from __future__ import annotations

from datetime import UTC, datetime

from repo_doctor import words
from repo_doctor.checks.base import Check, RepoContext, SkipCheck, register
from repo_doctor.forges.base import ForgeSnapshot, is_stale
from repo_doctor.models import Category, Finding, Severity


def _snapshot(repo: RepoContext, *, need_repo: bool = True) -> ForgeSnapshot:
    snap = repo.forge_snapshot
    if snap is None:
        raise SkipCheck(repo.forge_status or "the remote does not belong to a connected hosting")
    if need_repo and snap.repo is None:
        raise SkipCheck(snap.missing_reason or "repo not found on the hosting")
    return snap


class ForgeCheck(Check):
    category = Category.FORGE
    needs_forge = True


@register
class ForgeUnknownRemote(ForgeCheck):
    id = "forge-unknown-remote"
    title = "Remote points to an unknown repo"
    severity = Severity.MEDIUM

    def run(self, repo: RepoContext) -> list[Finding]:
        snap = _snapshot(repo, need_repo=False)
        if snap.repo is not None:
            return []
        return [
            self.finding(
                f"{snap.forge}:{snap.owner_path} – {snap.missing_reason or 'repo not found'}",
                key=snap.owner_path,
            )
        ]


def _behind_known_upstream(repo: RepoContext, branch: str, hosting_sha: str) -> bool:
    """The local default branch is only behind its upstream and that is exactly the hosting state.

    Then there is a single cause (missing pull) and `default-branch-behind` reports it (#285)."""
    if branch != repo.default_branch:
        return False
    info = next((b for b in repo.git.branches() if b.name == branch), None)
    if info is None or not info.upstream or info.upstream_gone or not info.behind:
        return False
    upstream = repo.git.run(
        "rev-parse",
        "--verify",
        "-q",
        "--end-of-options",
        f"refs/remotes/{info.upstream}",
        check=False,
    ).strip()
    return upstream == hosting_sha


@register
class ForgeMirrorDrift(ForgeCheck):
    id = "forge-mirror-drift"
    local_only = True
    title = "Local default branch differs from the hosting"
    severity = Severity.LOW

    def run(self, repo: RepoContext) -> list[Finding]:
        snap = _snapshot(repo)
        assert snap.repo is not None  # noqa: S101 - guaranteed by _snapshot
        remote_default = snap.repo.default_branch
        local_default = repo.default_branch
        findings = []
        if remote_default and local_default and remote_default != local_default:
            findings.append(
                self.finding(
                    f"default branch: {local_default} locally, {remote_default} on the hosting",
                    key="name",
                )
            )
        branch = remote_default or local_default
        if branch and snap.default_branch_sha and repo.git.ref_exists(f"refs/heads/{branch}"):
            local_sha = repo.git.run(
                "rev-parse", "--verify", "--end-of-options", f"refs/heads/{branch}"
            ).strip()
            if local_sha != snap.default_branch_sha:
                if repo.git.ref_exists(snap.default_branch_sha):
                    ahead, behind = repo.git.ahead_behind(local_sha, snap.default_branch_sha)
                    detail = f"locally +{ahead} / −{behind} commits"
                    if ahead and not behind:
                        return findings  # only unpushed commits – reported by `unpushed`
                    if not ahead and _behind_known_upstream(repo, branch, snap.default_branch_sha):
                        return findings  # only behind the fetched state – reported by default-branch-behind
                else:
                    detail = "the hosting has commits that are not here (fetch needed)"
                findings.append(
                    self.finding(
                        f"{branch}: {local_sha[:7]} locally, {snap.default_branch_sha[:7]} on the hosting – {detail}",
                        key="sha",
                    )
                )
        return findings


@register
class ForgeCiFailing(ForgeCheck):
    id = "forge-ci-failing"
    title = "CI fails on the default branch"
    severity = Severity.MEDIUM

    def run(self, repo: RepoContext) -> list[Finding]:
        snap = _snapshot(repo)
        if snap.ci is None or snap.ci.state == "unknown":
            raise SkipCheck("the CI status could not be determined")
        if snap.ci.state != "failure":
            return []
        number = f" (#{snap.ci.number})" if snap.ci.number else ""
        return [
            self.finding(
                "the last CI run on {ref} failed{number}".format(
                    ref=snap.ci.ref or "the default branch", number=number
                ),
                key="ci",
                url=snap.ci.url,
            )
        ]


@register
class ForgeNoBranchProtection(ForgeCheck):
    id = "forge-no-branch-protection"
    title = "Default branch without protection"
    severity = Severity.LOW

    def run(self, repo: RepoContext) -> list[Finding]:
        snap = _snapshot(repo)
        if snap.protected is None:
            raise SkipCheck("the hosting API cannot tell branch protection")
        if snap.protected or (snap.repo and snap.repo.archived):
            return []
        branch = snap.repo.default_branch if snap.repo else "?"
        return [
            self.finding(
                f"default branch {branch} has no protection (force push, deletion)",
                key="protection",
            )
        ]


@register
class ForgeSecurityAlerts(ForgeCheck):
    id = "forge-security-alerts"
    title = "Open security alerts"
    severity = Severity.HIGH

    def run(self, repo: RepoContext) -> list[Finding]:
        snap = _snapshot(repo)
        labels = {
            "dependabot": "Dependabot",
            "secret_scanning": "secret scanning",
            "code_scanning": "code scanning",
        }
        if snap.alerts is None:
            if snap.alerts_off:
                # the API replied that alerts are disabled in the repo – that is not a missing permission;
                # enabling them is watched by forge-security-features (#285)
                raise SkipCheck(
                    "alerts are turned off in the repo ({kinds}) – there is nothing to read".format(
                        kinds=", ".join(labels.get(k, k) for k in sorted(snap.alerts_off))
                    )
                )
            raise SkipCheck(
                "alerts are not available (the hosting does not support them or the token lacks permission)"
            )
        findings = []
        for kind, count in sorted(snap.alerts.items()):
            if count:
                sev = Severity.HIGH if kind == "secret_scanning" else Severity.MEDIUM
                findings.append(
                    self.finding(
                        "{count} ({kind})".format(
                            count=words.count(
                                count,
                                "open alert",
                                "open alerts",
                            ),
                            kind=labels.get(kind, kind),
                        ),
                        severity=sev,
                        key=kind,
                        count=count,
                    )
                )
        return findings


@register
class ForgeStalePrs(ForgeCheck):
    id = "forge-stale-prs"
    title = "Inactive pull requests and issues"
    severity = Severity.LOW

    def run(self, repo: RepoContext) -> list[Finding]:
        snap = _snapshot(repo)
        days = repo.config.limits.stale_pr_days
        stale = [i for i in snap.open_items if is_stale(i, days, repo.now)]
        if not stale:
            return []
        prs = [i for i in stale if i.kind == "pr"]
        issues = [i for i in stale if i.kind == "issue"]
        parts = []
        if prs:
            parts.append(words.count(len(prs), "open PR", "open PRs"))
        if issues:
            parts.append(words.count(len(issues), "issue", "issues"))
        return [
            self.finding(
                "{join} without activity for {days}+ days".format(
                    join=" and ".join(parts), days=days
                ),
                key="stale",
                items=[f"#{i.number} {i.title[:60]}" for i in stale[:10]],
            )
        ]


@register
class ForgeArchivedActive(ForgeCheck):
    id = "forge-archived-active"
    local_only = True
    title = "Archived repo with local activity"
    severity = Severity.MEDIUM

    def run(self, repo: RepoContext) -> list[Finding]:
        snap = _snapshot(repo)
        assert snap.repo is not None  # noqa: S101
        if not snap.repo.archived:
            return []
        last = repo.git.last_commit_ts()
        pushed = snap.repo.pushed_at
        unpushed = sum(b.ahead for b in repo.git.branches() if b.upstream)
        newer = (
            last is not None and pushed is not None and datetime.fromtimestamp(last, UTC) > pushed
        )
        if not (newer or unpushed):
            return []
        return [
            self.finding(
                "the repo is archived on the hosting (read only), but has new commits locally",
                key="archived",
            )
        ]
