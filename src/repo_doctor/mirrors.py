"""Repa, která jsou jen na hostingu: kopie v mezipaměti, aby je prošel běžný sken.

Sken pracuje nad gitem (soubory, historie, závislosti), takže repo bez lokálního klonu se
naklonuje do `<cache>/mirrors/<hosting>/<owner>/<repo>` a další sken jen stáhne novinky.
Kopie patří repo-doctoru: uživatel v ní nepracuje, léčba, synchronizace, úklid ani push ji
nepoužijí a repo-doctor ji smí přepsat i smazat (jen uvnitř složky `mirrors`).

Klonuje se přes SSH klíč nebo credential helper uživatele – token hostingu se do gitu
nepředává (stejně jako u pushe).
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
from repo_doctor.i18n import _

# Git LFS (je-li nainstalovaný globálně) by při checkoutu stahoval velké soubory – kopie je
# jen pro kontroly, ukazatele LFS stačí.
_ENV = {"GIT_LFS_SKIP_SMUDGE": "1"}


def mirrors_dir() -> Path:
    return paths.cache_dir() / "mirrors"


def root_label(forge: str) -> str:
    """Popisek „sledované složky“ u rep z hostingu (seskupení, reporty)."""
    return f"{forge}:"


def mirror_path(forge: str, full_name: str) -> Path:
    if not valid_owner_path(full_name):
        raise ValueError(_("neplatný název repa: {name}").format(name=full_name))
    return mirrors_dir() / forge / full_name


def identify(path: Path) -> tuple[str, str] | None:
    """(hosting, owner/repo), pokud je `path` kopie v mezipaměti, jinak None."""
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
    issues: list[tuple[str, str]] = field(default_factory=list)  # (hosting, zpráva)
    listed: set[str] = field(default_factory=set)  # hostingy, jejichž seznam se načetl celý


def clone_url(config: ForgeConfig, repo: ForgeRepo) -> str:
    preferred = repo.clone_ssh if config.clone_protocol == "ssh" else repo.clone_https
    return preferred or repo.clone_https or repo.clone_ssh


def local_keys(
    repos: Iterable[DiscoveredRepo], config: Config, ssh_config: SshConfig | None
) -> set[tuple[str, str]]:
    """(hosting, owner/repo malými písmeny) všech remotů lokálních klonů."""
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
    """Repa z hostingů se `scan_remote`, která nemají lokální klon."""
    out = HostingPlan()
    for fc in config.forges:
        forge = forges.forges.get(fc.name)
        if not fc.enabled or not fc.scan_remote or forge is None:
            continue
        try:
            listing = await forge.list_repos()
        except HttpError as err:
            out.warnings.append(
                _("{forge}: seznam rep z hostingu nejde načíst ({err})").format(
                    forge=fc.name, err=err
                )
            )
            out.issues.append((fc.name, _("seznam rep nejde načíst ({err})").format(err=err)))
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
                    _(
                        "{display}: repo má {mb} MB, víc než scan_max_mb = {limit} – přeskočeno "
                        "(naklonuj ho, nebo zvyš limit u hostingu)"
                    ).format(display=display, mb=repo.size_kb // 1024, limit=fc.scan_max_mb)
                )
                out.issues.append(
                    (
                        fc.name,
                        _("{name}: {mb} MB je víc než scan_max_mb = {limit}, neskenuje se").format(
                            name=repo.full_name, mb=repo.size_kb // 1024, limit=fc.scan_max_mb
                        ),
                    )
                )
                continue
            url = clone_url(fc, repo)
            if not url:
                continue
            out.repos.append(HostingRepo(fc.name, repo, url))
    return out


def _remove(path: Path) -> None:
    """Smaže kopii – jen uvnitř `mirrors_dir()`, nikdy přes symlink."""
    base = mirrors_dir().resolve()
    if path.is_symlink():
        path.unlink()
        return
    target = path.resolve()
    if target == base or not target.is_relative_to(base):
        raise ValueError(_("{path} není kopie v mezipaměti").format(path=path))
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
    """Naklonuje kopii, nebo ji srovná s hostingem (výchozí větev = stav na hostingu)."""
    path = item.path
    if path.exists() or path.is_symlink():
        git = Git(path, timeout=timeout)
        if _usable(git, item.url, path):
            git.fetch(timeout=timeout)
            _checkout_default(git, item.repo.default_branch)
            return
        _remove(path)  # rozbitá kopie nebo jiná URL (např. změněný clone_protocol)
    Git.clone(item.url, path, timeout=timeout, env=_ENV)


def refresh(git: Git, timeout: float = 600.0) -> None:
    """Kopii v mezipaměti srovná s hostingem: fetch a aktuální větev = její stav na hostingu."""
    git.fetch(timeout=timeout)
    _checkout_default(git, git.current_branch())


def _checkout_default(git: Git, branch: str | None) -> None:
    if not branch or not git.check_branch_name(branch):
        return
    remote_ref = f"refs/remotes/origin/{branch}"
    if not git.ref_exists(remote_ref):
        return  # prázdné repo
    git.run("checkout", "--quiet", "--force", "-B", branch, remote_ref, env=_ENV)


def _mirrors_in(folder: Path) -> list[Path]:
    """Kopie pod složkou hostingu (do pracovního stromu kopie se nesestupuje)."""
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
    """Smaže kopie rep, která už na hostingu nejsou (nebo mezitím dostala lokální klon).

    Jen u hostingů, jejichž seznam se načetl celý – výpadek API nesmí smazat kopie.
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
