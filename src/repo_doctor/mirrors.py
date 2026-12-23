"""Repositories that exist only on a hosting: cached copies so the regular scan can cover them.

The scan works on git (files, history, dependencies), so a repo without a local clone is
cloned into `<cache>/mirrors/<hosting>/<owner>/<repo>` and later scans only fetch new commits.
The copy belongs to repo-doctor: the user does not work in it, fixes, sync, cleanup and push
never use it, and repo-doctor may overwrite or delete it (only inside the `mirrors` folder).

Cloning uses the user's SSH key or credential helper – the hosting token is never passed to
git (same as for push).
"""

from __future__ import annotations

import shutil
from collections.abc import Iterable
from dataclasses import dataclass, field
from pathlib import Path

from repo_doctor import paths
from repo_doctor.config import Config, ForgeConfig
from repo_doctor.discovery import DiscoveredRepo, matches_any
from repo_doctor.forges import ForgeManager
from repo_doctor.forges.base import ForgeRepo, valid_owner_path
from repo_doctor.forges.urls import SshConfig, match_forge, parse_remote
from repo_doctor.gitwrap import Git, GitError
from repo_doctor.httpclient import HttpError

# Git LFS (if installed globally) would download large files on checkout – the copy is
# only for checks, LFS pointers are enough.
_ENV = {"GIT_LFS_SKIP_SMUDGE": "1"}


def mirrors_dir() -> Path:
    return paths.cache_dir() / "mirrors"


def root_label(forge: str) -> str:
    """ "Watched folder" label for repos from a hosting (grouping, reports)."""
    return f"{forge}:"


def mirror_path(forge: str, full_name: str) -> Path:
    if not valid_owner_path(full_name):
        raise ValueError(f"invalid repository name: {full_name}")
    return mirrors_dir() / forge / full_name


def identify(path: Path) -> tuple[str, str] | None:
    """(hosting, owner/repo) if `path` is a cached copy, otherwise None."""
    try:
        rel = path.resolve().relative_to(mirrors_dir().resolve())
    except (ValueError, OSError):
        return None
    parts = rel.parts
    if len(parts) < 3:
        return None
    return parts[0], "/".join(parts[1:])


@dataclass(frozen=True)
class HostingRepo:
    forge: str
    repo: ForgeRepo
    url: str

    @property
    def path(self) -> Path:
        return mirror_path(self.forge, self.repo.full_name)

    @property
    def display(self) -> str:
        return f"{self.forge}:{self.repo.full_name}"

    def discovered(self) -> DiscoveredRepo:
        path = self.path.resolve()
        return DiscoveredRepo(path=path, root=root_label(self.forge), display=str(path))


@dataclass
class HostingPlan:
    repos: list[HostingRepo] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    issues: list[tuple[str, str]] = field(default_factory=list)  # (hosting, message)
    listed: set[str] = field(default_factory=set)  # hostings whose repo list was loaded completely


def clone_url(config: ForgeConfig, repo: ForgeRepo) -> str:
    preferred = repo.clone_ssh if config.clone_protocol == "ssh" else repo.clone_https
    return preferred or repo.clone_https or repo.clone_ssh


def local_keys(
    repos: Iterable[DiscoveredRepo], config: Config, ssh_config: SshConfig | None
) -> set[tuple[str, str]]:
    """(hosting, lowercase owner/repo) of all remotes of local clones."""
    keys: set[tuple[str, str]] = set()
    for repo in repos:
        try:
            remotes = Git(repo.path, timeout=config.limits.git_timeout_s).remotes()
        except GitError:
            continue
        for url in remotes.values():
            parsed = parse_remote(url, ssh_config)
            forge = match_forge(parsed, config.forges) if parsed else None
            if forge and parsed:
                keys.add((forge.name, parsed.path.lower()))
    return keys


async def plan(config: Config, forges: ForgeManager, local: set[tuple[str, str]]) -> HostingPlan:
    """Repos from hostings with `scan_remote` that have no local clone."""
    out = HostingPlan()
    for fc in config.forges:
        forge = forges.forges.get(fc.name)
        if not fc.enabled or not fc.scan_remote or forge is None:
            continue
        try:
            listing = await forge.list_repos()
        except HttpError as err:
            out.warnings.append(
                f"{fc.name}: the hosting's repository list cannot be loaded ({err})"
            )
            out.issues.append((fc.name, f"the repository list cannot be loaded ({err})"))
            continue
        out.listed.add(fc.name)
        for repo in sorted(listing, key=lambda r: r.full_name.lower()):
            if (fc.name, repo.full_name.lower()) in local:
                continue
            if not valid_owner_path(repo.full_name):
                continue
            display = f"{fc.name}:{repo.full_name}"
            if config.ignore_repos and (
                matches_any(repo.full_name, config.ignore_repos) or display in config.ignore_repos
            ):
                continue
            if repo.fork and not fc.scan_forks:
                continue
            if repo.size_kb is not None and repo.size_kb > fc.scan_max_mb * 1024:
                out.warnings.append(
                    f"{display}: the repo has {repo.size_kb // 1024} MB, more than scan_max_mb = {fc.scan_max_mb} – skipped (clone it, or raise the hosting's limit)"
                )
                out.issues.append(
                    (
                        fc.name,
                        f"{repo.full_name}: {repo.size_kb // 1024} MB is more than scan_max_mb = {fc.scan_max_mb}, not scanned",
                    )
                )
                continue
            url = clone_url(fc, repo)
            if not url:
                continue
            out.repos.append(HostingRepo(fc.name, repo, url))
    return out


def _remove(path: Path) -> None:
    """Delete a copy – only inside `mirrors_dir()`, never through a symlink."""
    base = mirrors_dir().resolve()
    if path.is_symlink():
        path.unlink()
        return
    target = path.resolve()
    if target == base or not target.is_relative_to(base):
        raise ValueError(f"{path} is not a cached copy")
    shutil.rmtree(target)


def _usable(git: Git, url: str, path: Path) -> bool:
    try:
        return (
            git.is_repo()
            and git.toplevel() == path.resolve()
            and git.remotes().get("origin") == url
        )
    except (GitError, OSError):
        return False


def sync(item: HostingRepo, timeout: float = 600.0) -> None:
    """Clone the copy, or bring it in line with the hosting (default branch = state on the hosting)."""
    path = item.path
    if path.exists() or path.is_symlink():
        git = Git(path, timeout=timeout)
        if _usable(git, item.url, path):
            before = _refs(git)
            git.fetch_exact(timeout=timeout)
            _checkout_default(git, item.repo.default_branch)
            _drop_rewritten(git, before, timeout)
            return
        _remove(path)  # broken copy or different URL (e.g. changed clone_protocol)
    Git.clone(item.url, path, timeout=timeout, env=_ENV)


def refresh(git: Git, timeout: float = 600.0) -> None:
    """Bring the cached copy in line with the hosting: fetch, then current branch = its state on the hosting."""
    before = _refs(git)
    git.fetch_exact(timeout=timeout)
    _checkout_default(git, git.current_branch())
    _drop_rewritten(git, before, timeout)


def _refs(git: Git) -> dict[str, str]:
    """Ref name -> commit (tags peeled), for comparing the copy before and after a fetch."""
    out = git.run("for-each-ref", "--format=%(refname) %(objectname) %(*objectname)", check=False)
    refs: dict[str, str] = {}
    for line in out.splitlines():
        name, sha, *peeled = line.split()
        refs[name] = peeled[0] if peeled else sha
    return refs


def _drop_rewritten(git: Git, before: dict[str, str], timeout: float) -> None:
    """After a history rewrite on the hosting (a ref deleted or moved somewhere that does not
    contain its old commit) drop the old commits from the copy for good: the reflog and the
    objects nothing points to any more. An ordinary fetch of new commits skips this."""
    after = _refs(git)
    rewritten = False
    for name, old in before.items():
        new = after.get(name)
        if new == old:
            continue
        if new is None or not git.ok("merge-base", "--is-ancestor", old, new):
            rewritten = True
            break
    if not rewritten:
        return
    git.run("reflog", "expire", "--expire=now", "--all", check=False)
    git.run("gc", "--quiet", "--prune=now", check=False, timeout=timeout)


def _checkout_default(git: Git, branch: str | None) -> None:
    if not branch or not git.check_branch_name(branch):
        return
    remote_ref = f"refs/remotes/origin/{branch}"
    if not git.ref_exists(remote_ref):
        return  # empty repo
    git.run("checkout", "--quiet", "--force", "-B", branch, remote_ref, env=_ENV)
    _drop_other_branches(git, branch)


def _drop_other_branches(git: Git, keep: str) -> None:
    """Only the checked-out branch stays local: an old default branch (renamed on the hosting)
    would otherwise keep the rewritten history reachable."""
    out = git.run("for-each-ref", "--format=%(refname)", "refs/heads", check=False)
    for ref in out.split():
        if ref != f"refs/heads/{keep}":
            git.run("update-ref", "-d", "--", ref, check=False)


def _mirrors_in(folder: Path) -> list[Path]:
    """Copies under the hosting folder (does not descend into a copy's working tree)."""
    found: list[Path] = []
    stack = [folder]
    while stack:
        current = stack.pop()
        if (current / ".git").exists():
            found.append(current)
            continue
        try:
            children = [c for c in current.iterdir() if c.is_dir() and not c.is_symlink()]
        except OSError:
            continue
        stack.extend(children)
    return found


def prune(keep: Iterable[Path], forges: Iterable[str]) -> None:
    """Delete copies of repos that are no longer on the hosting (or got a local clone meanwhile).

    Only for hostings whose repo list was loaded completely – an API outage must not delete copies.
    """
    keep_set = {p.resolve() for p in keep}
    for forge in forges:
        folder = mirrors_dir() / forge
        if not folder.is_dir() or folder.is_symlink():
            continue
        for repo in _mirrors_in(folder):
            if repo.resolve() in keep_set:
                continue
            try:
                _remove(repo)
            except (OSError, ValueError):
                continue
