"""Sending fixes out: branch push, PR/MR and merge (on the host and locally).

Builds on the treatment (`fixes`), which creates the branch `repo-doctor/fixes-<date>`. Each step is
separate and has a `plan_*` (changes nothing, used for the preview) and `apply_*` (checks the state
again right before writing) pair:

- `push`: sends only the fix branch (or the default branch after a local merge), never force or tags;
    new commits go through `guard` (secrets) first and hooks stay disabled.
- `pr`: creates a PR/MR via the host API (token from the host configuration, needs write permission).
- `merge`: merges the PR on the host, but only when CI is green (or there is none) and the host reports
    `mergeable`; the host gets the head SHA, so the merge fails if the branch changed in the meantime.
- `merge-local`: only a fast-forward of the default branch; the working tree is untouched unless the
    default branch is checked out. Never a merge commit, rebase or reset.
"""

from __future__ import annotations

from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from pathlib import Path

import httpx

from repo_doctor import words
from repo_doctor.config import Config
from repo_doctor.fixes import BRANCH_PREFIX
from repo_doctor.forges import ForgeUnavailable, connect_forge
from repo_doctor.forges.base import (
    CIStatus,
    Forge,
    ForgeRepo,
    PullRequestInfo,
    pick_merge_method,
)
from repo_doctor.forges.urls import RemoteURL, SshConfig, match_forge, parse_remote
from repo_doctor.gitwrap import Git, GitError
from repo_doctor.guard import render, run_guard
from repo_doctor.httpclient import AuthError, ForbiddenError, HttpError, NotFoundError
from repo_doctor.masking import redact, redact_url_credentials
from repo_doctor.pipeline import attach_needs
from repo_doctor.sshhelp import friendly_git_error

ZERO_SHA = "0" * 40


class PublishRefused(Exception):
    """The step cannot be done safely; the message explains why and what to do next."""


@dataclass
class CommitInfo:
    sha: str
    subject: str
    body: str = ""

    @property
    def short(self) -> str:
        return self.sha[:8]


# ---------------------------------------------------------------------------- common


def _check_repo(git: Git) -> None:
    if git.dubious_ownership():
        raise PublishRefused("The repo belongs to another user – repo-doctor never changes it.")


def fix_branches(git: Git) -> list[str]:
    """repo-doctor fix branches, newest first."""
    out = git.run(
        "for-each-ref",
        "--sort=-committerdate",
        "--format=%(refname:short)",
        f"refs/heads/{BRANCH_PREFIX}*",
        check=False,
    )
    return [line.strip() for line in out.splitlines() if line.strip()]


def is_merged(git: Git, branch: str, default: str | None) -> bool:
    """The fix branch has no commits beyond the default branch – it is already in it (merged locally)."""
    if not default or default == branch or git.rev_parse(f"refs/heads/{default}") is None:
        return False
    return git.is_ancestor(f"refs/heads/{branch}", f"refs/heads/{default}")


def pending_fix_branches(git: Git, default: str | None = None) -> list[str]:
    """Fix branches still waiting to be sent (not in the default branch), newest first.

    A branch with 0 commits beyond the default one (already merged) is not work in progress (#230)."""
    default = default if default is not None else git.default_branch()
    return [b for b in fix_branches(git) if not is_merged(git, b, default)]


def fix_branch_state(git: Git, config: Config) -> tuple[str, bool | None] | None:
    """Newest unmerged fix branch and whether it is on the remote in the same form (None = no remote).

    Lightweight variant of `local_status` for the overview (#215): only reads refs, plans nothing."""
    found = pending_fix_branches(git)
    if not found:
        return None
    branch = found[0]
    try:
        remote = pick_remote(git, config)
    except PublishRefused:
        return branch, None
    sha = git.rev_parse(f"refs/heads/{branch}")
    return branch, git.rev_parse(f"refs/remotes/{remote}/{branch}") == sha


def resolve_branch(git: Git, branch: str | None) -> str:
    """Fix branch to send: the given one (only `repo-doctor/fixes-*`), otherwise the newest unmerged one
    (the same one the Publishing fixes page shows), and if there is none, the newest of all."""
    if branch is None:
        found = pending_fix_branches(git) or fix_branches(git)
        if not found:
            raise PublishRefused(
                f"The repo has no fix branch {BRANCH_PREFIX}* – run the fixes first (f)."
            )
        return found[0]
    if not branch.startswith(BRANCH_PREFIX) or not git.check_branch_name(branch):
        raise PublishRefused(f"Only a fix branch {BRANCH_PREFIX}* can be sent, not {branch}.")
    if git.rev_parse(f"refs/heads/{branch}") is None:
        raise PublishRefused(f"Branch {branch} does not exist.")
    return branch


def default_branch(git: Git) -> str:
    name = git.default_branch()
    if name is None or git.rev_parse(f"refs/heads/{name}") is None:
        raise PublishRefused("The default branch of the repo could not be determined.")
    return name


def pick_remote(git: Git, config: Config) -> str:
    remotes = git.remotes()
    if not remotes:
        raise PublishRefused(
            "The repo has no remote – push and PR are not possible. A local merge works without one."
        )
    wanted = config.publish.remote
    if wanted:
        if wanted not in remotes:
            raise PublishRefused(
                f"Remote {wanted} from the [publish] settings does not exist in the repo."
            )
        return wanted
    default = git.default_branch()
    tracked = git.config_get(f"branch.{default}.remote") if default else None
    for candidate in (tracked, "origin"):
        if candidate in remotes:
            return candidate
    if len(remotes) == 1:
        return next(iter(remotes))
    raise PublishRefused(
        "The repo has several remotes ({names}) – pick one in the [publish] remote setting.".format(
            names=", ".join(sorted(remotes))
        )
    )


def _commit_infos(git: Git, *revs: str) -> list[CommitInfo]:
    return [CommitInfo(*c) for c in git.log_commits(*revs)]


# ---------------------------------------------------------------------------- push


@dataclass
class PushPlan:
    branch: str
    remote: str
    remote_url: str  # without credentials
    sha: str
    commits: list[CommitInfo] = field(default_factory=list)
    is_default: bool = False


def plan_push(
    git: Git, config: Config, branch: str | None = None, *, default: bool = False
) -> PushPlan:
    """What gets sent. `default=True` = the default branch (after a local merge), otherwise the fix branch."""
    _check_repo(git)
    if git.status().conflicted:
        raise PublishRefused("The repo has unresolved conflicts – resolve them first.")
    name = default_branch(git) if default else resolve_branch(git, branch)
    remote = pick_remote(git, config)
    sha = git.rev_parse(f"refs/heads/{name}")
    if sha is None:  # pragma: no cover - handled above
        raise PublishRefused(f"Branch {name} does not exist.")
    tracking = git.rev_parse(f"refs/remotes/{remote}/{name}")
    if tracking is not None and not git.is_ancestor(tracking, sha):
        raise PublishRefused(
            f"Branch {name} on {remote} differs from the local one (it is not an ancestor). Fetch and reconcile it manually – repo-doctor never rewrites history."
        )
    commits = [CommitInfo(*c) for c in git.commits_not_on_remotes(f"refs/heads/{name}")]
    if not commits:
        raise PublishRefused(
            f"Nothing to send – all commits of branch {name} are already on a remote."
        )
    result = run_guard(git.path, [f"refs/heads/{name} {sha} refs/heads/{name} {ZERO_SHA}"], config)
    if result.blocked:
        raise PublishRefused(render(result))
    url = redact_url_credentials((git.push_urls(remote) or [git.remotes()[remote]])[0])
    return PushPlan(name, remote, url, sha, commits, is_default=default)


def apply_push(git: Git, plan: PushPlan, config: Config) -> PushPlan:
    """Pushes the branch. The state is checked again (the branch must not change since the preview)."""
    fresh = plan_push(git, config, plan.branch, default=plan.is_default)
    if fresh.sha != plan.sha or fresh.remote != plan.remote:
        raise PublishRefused("The branch changed since the preview – try again.")
    try:
        git.push_branch(plan.remote, plan.branch)
    except GitError as err:
        raise PublishRefused(
            f"Push failed: {friendly_git_error(err.stderr, git.remotes().get(plan.remote))[:400]}"
        ) from err
    return plan


# ---------------------------------------------------------------------------- hosting


@dataclass
class Hosting:
    """The repo's host: a client with a token and the repo data. Call `aclose()` after use."""

    forge: Forge
    repo: ForgeRepo
    remote: str
    owner_path: str

    async def aclose(self) -> None:
        await self.forge.client.aclose()


def describe_http_error(err: HttpError, action: str) -> str:
    """Readable message for a host API error (`action` = e.g. "creating the PR")."""
    if isinstance(err, AuthError):
        return f"The host rejected the token (invalid or expired) while: {action}."
    if isinstance(err, ForbiddenError):
        return f"The token has no write permission while: {action}. It needs Contents and Pull requests: read & write (GitLab scope api)."
    if isinstance(err, NotFoundError):
        return f"The host returned 404 while: {action} – the repo does not exist or the token has no access to it."
    if err.status in (405, 409, 422):
        return f"The host refused ({err.status}) while: {action} – {err!s}"
    return f"{action}: {err}"


async def connect(
    git: Git,
    config: Config,
    remote: str,
    *,
    transport: httpx.AsyncBaseTransport | None = None,
    ssh_config: SshConfig | None = None,
) -> Hosting:
    """Finds the host by the remote URL and connects to it with the token from the configuration."""
    url = git.remotes().get(remote)
    parsed: RemoteURL | None = parse_remote(url, ssh_config or SshConfig.load()) if url else None
    forge_config = match_forge(parsed, config.forges) if parsed else None
    if parsed is None or forge_config is None:
        raise PublishRefused(
            f"Remote {remote} does not belong to any configured host – add it on the Hosts screen (2)."
        )
    try:
        forge = connect_forge(forge_config, transport=transport, ttl=0)
    except ForgeUnavailable as err:
        raise PublishRefused(f"Host {forge_config.name} cannot be used: {err}") from err
    if not forge.authenticated:
        await forge.client.aclose()
        raise PublishRefused(
            f"Host {forge_config.name} has no token – PRs and merges need a token with write permission."
        )
    try:
        repo = await forge.get_repo(parsed.path)
    except HttpError as err:
        await forge.client.aclose()
        raise PublishRefused(describe_http_error(err, "loading the repo")) from err
    if repo.archived:
        await forge.client.aclose()
        raise PublishRefused("The repo is archived on the host (read-only).")
    return Hosting(forge, repo, remote, parsed.path)


async def with_hosting[T](
    git: Git,
    config: Config,
    work: Callable[[Hosting], Awaitable[T]],
    *,
    transport: httpx.AsyncBaseTransport | None = None,
) -> T:
    """Connects to the host of the repo's remote, runs `work` and always closes the client."""
    hosting = await connect(git, config, pick_remote(git, config), transport=transport)
    try:
        return await work(hosting)
    finally:
        await hosting.aclose()


# ---------------------------------------------------------------------------- PR


@dataclass
class PRPlan:
    branch: str
    base: str
    title: str
    body: str
    forge: str
    owner_path: str
    commits: list[CommitInfo] = field(default_factory=list)


def pr_text(commits: list[CommitInfo]) -> tuple[str, str]:
    """PR title and description from the fix branch commits (only what repo-doctor wrote itself)."""
    if len(commits) == 1:
        title = commits[0].subject
    else:
        title = f"chore(repo-doctor): automatic fixes ({len(commits)})"
    lines = [
        f"Automatic fixes from repo-doctor – {words.commits(len(commits))}:",
        "",
    ]
    for c in commits:
        lines.append(f"- `{c.short}` {c.subject}")
        lines.extend(f"  {line}".rstrip() for line in c.body.splitlines())
    lines += ["", "Created by repo-doctor. Review the changes before merging."]
    return redact(title), redact("\n".join(lines))


async def plan_pr(git: Git, hosting: Hosting, config: Config, branch: str | None = None) -> PRPlan:
    _check_repo(git)
    name = resolve_branch(git, branch)
    sha = git.rev_parse(f"refs/heads/{name}")
    if git.rev_parse(f"refs/remotes/{hosting.remote}/{name}") != sha:
        raise PublishRefused(
            f"Branch {name} is not on {hosting.remote} in its current form – push it first."
        )
    base = hosting.repo.default_branch
    if not base:
        raise PublishRefused("The host does not report a default branch for the repo.")
    try:
        existing = await hosting.forge.find_pr(hosting.repo, name)
    except HttpError as err:
        raise PublishRefused(describe_http_error(err, "looking up the PR")) from err
    if existing is not None and existing.state == "open":
        raise PublishRefused(f"A PR already exists: #{existing.number} {existing.url}")
    if existing is not None and existing.state == "merged":
        raise PublishRefused(
            f"PR #{existing.number} from this branch is already merged: {existing.url}"
        )
    commits = _new_commits(git, f"refs/remotes/{hosting.remote}/{base}", name)
    if not commits:
        raise PublishRefused(f"Branch {name} has no new commits compared with {base}.")
    title, body = pr_text(commits)
    return PRPlan(name, base, title, body, hosting.forge.name, hosting.owner_path, commits)


def _new_commits(git: Git, base_ref: str, branch: str) -> list[CommitInfo]:
    """Commits of `branch` not in `base_ref`; without `base_ref`, those not on any remote."""
    if git.rev_parse(base_ref) is None:
        return [CommitInfo(*c) for c in git.commits_not_on_remotes(f"refs/heads/{branch}")]
    return _commit_infos(git, f"{base_ref}..refs/heads/{branch}")


async def apply_pr(git: Git, hosting: Hosting, config: Config, plan: PRPlan) -> PullRequestInfo:
    fresh = await plan_pr(git, hosting, config, plan.branch)
    if fresh.base != plan.base:
        raise PublishRefused(
            "The default branch on the host changed since the preview – try again."
        )
    try:
        return await hosting.forge.create_pr(
            hosting.repo, head=plan.branch, base=plan.base, title=plan.title, body=plan.body
        )
    except HttpError as err:
        raise PublishRefused(describe_http_error(err, "creating the PR")) from err


# ---------------------------------------------------------------------------- merge on the host


@dataclass
class MergePlan:
    pr: PullRequestInfo
    ci: CIStatus
    method: str | None
    blockers: list[str] = field(default_factory=list)

    @property
    def ready(self) -> bool:
        return not self.blockers


def _ci_blocker(ci: CIStatus) -> str | None:
    if ci.state in ("success", "none"):
        return None
    if ci.state == "pending":
        return "CI is still running – wait until it finishes."
    if ci.state == "failure":
        return "CI failed – fix it before merging the PR."
    why = ci.note or "the token is not allowed to read it"
    return f"The CI status cannot be determined ({why}) – merge is not offered."


async def plan_merge(
    git: Git, hosting: Hosting, config: Config, branch: str | None = None
) -> MergePlan:
    _check_repo(git)
    name = resolve_branch(git, branch)
    forge, repo = hosting.forge, hosting.repo
    try:
        found = await forge.find_pr(repo, name)
        if found is None:
            raise PublishRefused(f"There is no PR for branch {name} – create it first.")
        pr = await forge.get_pr(repo, found.number)  # the list has no `mergeable`
        ci = await forge.pr_ci(repo, pr)
    except HttpError as err:
        raise PublishRefused(describe_http_error(err, "loading the PR")) from err
    if pr.state == "merged":
        raise PublishRefused(f"PR #{pr.number} is already merged: {pr.url}")
    if pr.state == "closed":
        raise PublishRefused(f"PR #{pr.number} is closed: {pr.url}")
    return MergePlan(
        pr,
        ci,
        pick_merge_method(repo, config.publish.merge_method),
        _merge_blockers(pr, ci, git.rev_parse(f"refs/heads/{name}")),
    )


def _merge_blockers(pr: PullRequestInfo, ci: CIStatus, local_sha: str | None) -> list[str]:
    """What blocks merging the PR (empty = it can be merged)."""
    blockers: list[str] = []
    if local_sha and pr.head_sha and local_sha != pr.head_sha:
        blockers.append(
            "The branch on the host differs from the local one – sync them (push or fetch) and try again."
        )
    if pr.mergeable is False:
        blockers.append(
            "The PR cannot be merged (conflict, branch protection or missing approval)."
        )
    elif pr.mergeable is None:
        blockers.append(
            "The host is still working out whether the PR can be merged – try again in a moment."
        )
    if blocker := _ci_blocker(ci):
        blockers.append(blocker)
    return blockers


async def apply_merge(
    git: Git, hosting: Hosting, config: Config, plan: MergePlan
) -> PullRequestInfo:
    """Merges the PR. The state (including CI) is loaded again, and if anything blocks it, it does not merge."""
    fresh = await plan_merge(git, hosting, config, plan.pr.head_branch or None)
    if fresh.pr.number != plan.pr.number or fresh.pr.head_sha != plan.pr.head_sha:
        raise PublishRefused("The PR changed since the preview – try again.")
    if not fresh.ready:
        raise PublishRefused("\n".join(fresh.blockers))
    try:
        await hosting.forge.merge_pr(hosting.repo, fresh.pr, fresh.method)
        return await hosting.forge.get_pr(hosting.repo, fresh.pr.number)
    except HttpError as err:
        raise PublishRefused(describe_http_error(err, "merging the PR")) from err


# ---------------------------------------------------------------------------- status (Publishing fixes page)


@dataclass
class PublishStatus:
    """Where the fix is on its way out – for the Publishing fixes page. Changes nothing and requires nothing.

    The local part (`branch`…`default_ahead`) is always determined; the host part (`pr`, `ci`,
    `blockers`) only when the host can be reached – otherwise `hosting_note` says why not.
    """

    branch: str | None = None
    default: str | None = None
    remote: str | None = None
    commits: list[CommitInfo] = field(
        default_factory=list
    )  # fix branch compared with the default one
    pushed: bool | None = None  # the fix branch is on the remote in the same form
    can_merge_local: bool = False
    merge_local_note: str = ""  # why a local merge is not possible now
    no_remote: bool = False  # the repo has no remote
    default_ahead: int = 0  # default branch commits that are not on any remote
    pr: PullRequestInfo | None = None
    ci: CIStatus | None = None
    blockers: list[str] = field(default_factory=list)
    hosting_note: str = ""
    local_note: str = ""  # why the local part is missing (e.g. no fix branch)

    @property
    def can_merge(self) -> bool:
        return self.pr is not None and self.pr.state == "open" and not self.blockers

    @property
    def local_only(self) -> bool:
        """Repo without a remote: the fix path goes only through a local merge – push, PR and merge on
        the host are not possible (#230)."""
        return self.no_remote


def local_status(git: Git, config: Config) -> PublishStatus:
    """Local part of the status: the fix branch, whether it is on the remote, and what can be merged/sent."""
    st = PublishStatus()
    try:
        _check_repo(git)
        st.default = default_branch(git)
    except PublishRefused as err:
        st.local_note = str(err)
        return st
    try:
        st.remote = pick_remote(git, config)
    except PublishRefused as err:
        st.hosting_note = str(err)
        st.no_remote = not git.remotes()
    try:
        st.default_ahead = len(git.commits_not_on_remotes(f"refs/heads/{st.default}"))
    except GitError:  # pragma: no cover - a repo git cannot read
        st.default_ahead = 0
    every = fix_branches(git)
    found = pending_fix_branches(git, st.default)
    if not found:
        st.local_note = (
            f"The fix branch {every[0]} is already merged into {st.default} – there is nothing to publish. Treatment (f) creates a new one."
            if every
            else f"The repo has no fix branch {BRANCH_PREFIX}* – run the fixes first (f)."
        )
        return st
    st.branch = found[0]
    sha = git.rev_parse(f"refs/heads/{st.branch}")
    # commits beyond the default branch (as in a local merge), not all commits of the branch –
    # without a remote, commits_not_on_remotes would return the whole history (#199)
    if git.rev_parse(f"refs/heads/{st.default}") is not None:
        st.commits = _commit_infos(git, f"refs/heads/{st.default}..refs/heads/{st.branch}")
    else:
        base = f"refs/remotes/{st.remote}/{st.default}" if st.remote else ""
        st.commits = _new_commits(git, base, st.branch)
    if st.remote:
        st.pushed = git.rev_parse(f"refs/remotes/{st.remote}/{st.branch}") == sha
    try:
        plan_merge_local(git, config, st.branch)
        st.can_merge_local = True
    except PublishRefused as err:
        st.can_merge_local = False
        st.merge_local_note = str(err)
    return st


async def hosting_status(git: Git, hosting: Hosting, status: PublishStatus) -> None:
    """Fills `status` with the PR, CI (also per check) and merge blockers from the host."""
    if status.branch is None:
        return
    forge, repo = hosting.forge, hosting.repo
    try:
        found = await forge.find_pr(repo, status.branch)
        if found is None:
            return
        pr = await forge.get_pr(repo, found.number)
        ci = await forge.pr_ci(repo, pr)
    except HttpError as err:
        status.hosting_note = describe_http_error(err, "loading the PR")
        return
    status.pr, status.ci = pr, ci
    if ci.jobs and pr.head_sha:
        sha = pr.head_sha  # the API does not return job dependencies (`needs`), they are read from the workflow at the PR commit

        def read(path: str) -> str | None:
            blob = git.show_file(sha, path)
            return blob.decode("utf-8", "replace") if blob is not None else None

        try:
            attach_needs(ci.jobs, read)
        except (GitError, OSError, RecursionError, ValueError, TypeError, MemoryError):
            for job in ci.jobs:  # optional enrichment; on error the flat list stays
                job.needs = []
    if pr.state == "open":
        status.blockers = _merge_blockers(pr, ci, git.rev_parse(f"refs/heads/{status.branch}"))


async def publish_status(
    git: Git,
    config: Config,
    *,
    online: bool = True,
    transport: httpx.AsyncBaseTransport | None = None,
) -> PublishStatus:
    """The full status; the host is read only with `online` and when the repo has a token – otherwise the note says so."""
    status = local_status(git, config)
    if status.branch is None or status.remote is None:
        return status
    if not online:
        status.hosting_note = "Offline mode – PR and CI are not loaded."
        return status
    try:
        hosting = await connect(git, config, status.remote, transport=transport)
    except PublishRefused as err:
        status.hosting_note = str(err)
        return status
    try:
        await hosting_status(git, hosting, status)
    finally:
        await hosting.aclose()
    return status


# ---------------------------------------------------------------------------- local merge


@dataclass
class LocalMergePlan:
    branch: str
    target: str
    old: str  # SHA of the default branch before the merge
    new: str  # SHA of the fix branch
    commits: list[CommitInfo] = field(default_factory=list)
    files: list[str] = field(default_factory=list)
    checked_out: bool = False  # the default branch is in this working tree → files will change
    kept: list[str] = field(default_factory=list)  # stop being tracked, stay on disk
    restored: list[str] = field(default_factory=list)  # put back on disk after the merge (#198)


def plan_merge_local(git: Git, config: Config, branch: str | None = None) -> LocalMergePlan:
    _check_repo(git)
    name = resolve_branch(git, branch)
    target = default_branch(git)
    if name == target:
        raise PublishRefused("The fix branch is also the default branch – nothing to merge.")
    old = git.rev_parse(f"refs/heads/{target}")
    new = git.rev_parse(f"refs/heads/{name}")
    if old is None or new is None:  # pragma: no cover - handled above
        raise PublishRefused("The branch does not exist.")
    if old == new or git.is_ancestor(new, old):
        raise PublishRefused(f"Branch {name} is already in {target} – nothing to merge.")
    if not git.is_ancestor(old, new):
        raise PublishRefused(
            f"The default branch {target} has moved on in the meantime (history diverged). repo-doctor only does fast-forward – bring {name} up to date manually (rebase or merge)."
        )
    other = git.worktree_branches().get(target)
    here = git.toplevel()
    checked_out = other is not None and here is not None and Path(other) == here
    if other is not None and not checked_out:
        raise PublishRefused(f"Branch {target} is checked out in another working tree ({other}).")
    files = [f for f in git.run("diff", "--name-only", "-z", old, new, "--").split("\0") if f]
    kept: list[str] = []
    if checked_out:
        _check_worktree(git, files)
        from repo_doctor.sync import kept_files

        kept = kept_files(git, old, new)
    commits = _commit_infos(git, f"refs/heads/{target}..refs/heads/{name}")
    return LocalMergePlan(name, target, old, new, commits, files, checked_out, kept)


def _check_worktree(git: Git, files: list[str]) -> None:
    """A fast-forward changes files – allowed only in a clean working tree."""
    from repo_doctor.sync import overwrite_clash

    st = git.status()
    tracked = (
        st.staged + st.modified + st.conflicted
    )  # untracked ones are handled by `overwrite_clash`
    if tracked:
        raise PublishRefused(
            f"The repo has uncommitted changes ({words.files(tracked)}) and the default branch is checked out – commit them or stash them."
        )
    if not git.worktree_is_path():
        raise PublishRefused(
            "The repo working tree is elsewhere than the repo (core.worktree) – nothing is changed."
        )
    if any(k.startswith(("filter.", "merge.")) for k, _v in git.hardening_pairs()):
        raise PublishRefused(
            "The repo has its own filters/drivers in .git/config – merge manually (git merge --ff-only)."
        )
    clash = overwrite_clash(git, files)
    if clash:
        raise PublishRefused(
            "Untracked or ignored files would be overwritten: {files}".format(
                files=", ".join(clash[:3])
            )
        )


def apply_merge_local(git: Git, config: Config, plan: LocalMergePlan) -> LocalMergePlan:
    fresh = plan_merge_local(git, config, plan.branch)
    if (fresh.old, fresh.new) != (plan.old, plan.new):
        raise PublishRefused("The branches changed since the preview – try again.")
    try:
        if plan.checked_out:
            git.run("merge", "--ff-only", "--no-edit", "--quiet", plan.new)
        else:
            git.move_branch(plan.target, plan.new, plan.old)
    except GitError as err:
        raise PublishRefused(f"Merge failed: {(err.stderr.strip() or str(err))[:300]}") from err
    if plan.checked_out:
        from repo_doctor.sync import kept_files, restore_files

        # files the fix stopped tracking (env-committed) were deleted from disk by git during the merge
        keep = sorted(set(plan.kept) | set(kept_files(git, plan.old, plan.new, after=True)))
        plan.restored = restore_files(git, plan.old, keep)
    return plan
