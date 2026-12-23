"""Common interface of checks and the repository context."""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime
from functools import cached_property
from pathlib import Path
from typing import TYPE_CHECKING, Any, ClassVar

from repo_doctor.config import Config
from repo_doctor.discovery import matches_any
from repo_doctor.ecosystem import Ecosystem, detect
from repo_doctor.gitwrap import Git, StatusSummary
from repo_doctor.models import (
    Category,
    Confidence,
    Finding,
    Location,
    Patch,
    RemoteInfo,
    Severity,
    Visibility,
)

if TYPE_CHECKING:
    from repo_doctor.deps import DepsData
    from repo_doctor.forges.base import ForgeSnapshot


class SkipCheck(Exception):
    """The check cannot run (offline, no hosting…). The message is the reason shown to the user."""


@dataclass
class RepoContext:
    """Everything a check needs to know about the repository. Lazy, cached, read-only."""

    path: Path
    name: str
    root: str
    config: Config
    git: Git
    now: datetime = field(default_factory=lambda: datetime.now(UTC))
    offline: bool = False
    remotes: list[RemoteInfo] = field(default_factory=list)
    forge_name: str | None = None
    forge_snapshot: ForgeSnapshot | None = None
    forge_status: str | None = None  # why hosting data is missing
    visibility: Visibility = "unknown"
    deps: DepsData | None = None
    deps_status: str | None = None
    noreply_email: str | None = None  # the user's noreply address on the hosting (from the API)
    action_shas: dict[str, str] = field(default_factory=dict)  # "owner/repo@ref" → commit SHA
    # fingerprints of made-up values from gitleaks that are not reported (counted in the report)
    hidden_fakes: set[str] = field(default_factory=set)
    hosting_only: bool = (
        False  # copy of a repo from the hosting in the cache (`repo_doctor.mirrors`)
    )

    # -- files -----------------------------------------------------------
    @cached_property
    def all_files(self) -> list[str]:
        """Tracked files + untracked non-ignored ones (without ignore_paths from the config)."""
        files = self.git.ls_files(untracked=True)
        ignore = self.config.ignore_paths
        return [f for f in files if not (ignore and matches_any(f, ignore))]

    @cached_property
    def all_files_set(self) -> frozenset[str]:
        return frozenset(self.all_files)

    @cached_property
    def tracked_files(self) -> list[str]:
        files = self.git.ls_files()
        ignore = self.config.ignore_paths
        return [f for f in files if not (ignore and matches_any(f, ignore))]

    @cached_property
    def tracked_set(self) -> frozenset[str]:
        return frozenset(self.tracked_files)

    @cached_property
    def ecosystems(self) -> set[Ecosystem]:
        return detect(self.all_files)

    @cached_property
    def status(self) -> StatusSummary:
        return self.git.status()

    @cached_property
    def default_branch(self) -> str | None:
        return self.git.default_branch()

    @cached_property
    def head(self) -> str | None:
        return self.git.head_sha()

    @cached_property
    def default_branch_view(self) -> tuple[str, str] | None:
        """(ref, name) of the default branch if the checkout is on another branch and commit; otherwise None.

        The remote branch takes precedence (`origin/main`): workflows triggered by events such as
        `pull_request_target` or `schedule` run in their form from the default branch on the hosting.
        Read only via `git ls-tree` / `git cat-file`, no checkout.
        """
        name = self.default_branch
        if not name or self.git.current_branch() == name:
            return None
        candidates = [f"refs/remotes/{r}/{name}" for r in self.git.remotes()]
        candidates.append(f"refs/heads/{name}")
        for ref in candidates:
            sha = self.git.rev_parse(ref)
            if sha:
                return None if sha == self.head else (ref, name)
        return None

    def read_ref_text(self, ref: str, rel: str, limit_kb: int | None = None) -> str | None:
        """File content from another commit (None for binary, too large or missing)."""
        limit = (limit_kb or self.config.limits.max_file_kb) * 1024
        data = self.git.show_file(ref, rel)
        if data is None or len(data) > limit or b"\0" in data[:8192]:
            return None
        return data.decode("utf-8", "replace")

    def exists(self, rel: str) -> bool:
        return (self.path / rel).exists()

    def has_any(self, *names: str) -> bool:
        lowered = {f.lower() for f in self.all_files}
        return any(n.lower() in lowered for n in names) or any(self.exists(n) for n in names)

    def read_text(self, rel: str, limit_kb: int | None = None) -> str | None:
        """File content from the working tree (None for binary, too large or missing)."""
        target = self.path / rel
        limit = (limit_kb or self.config.limits.max_file_kb) * 1024
        try:
            if not target.is_file() or target.is_symlink() or target.stat().st_size > limit:
                return None
            data = target.read_bytes()
        except OSError:
            return None
        if b"\0" in data[:8192]:
            return None
        return data.decode("utf-8", "replace")


class Check:
    """Base of a check. A subclass sets the metadata and implements `run`."""

    id: ClassVar[str]
    title: ClassVar[str]
    severity: ClassVar[Severity]
    category: ClassVar[Category]
    fixable: ClassVar[bool] = False
    network: ClassVar[bool] = False  # needs the network (skipped in offline mode)
    needs_forge: ClassVar[bool] = False  # needs data from the connected hosting
    # rates local work (changes, branches, stashes, hooks) – pointless for a hosting-only repo
    local_only: ClassVar[bool] = False

    def run(self, repo: RepoContext) -> list[Finding]:
        raise NotImplementedError

    def fix(self, repo: RepoContext, findings: list[Finding]) -> Patch | None:
        """Proposes a fix. Must not change anything – only returns a Patch."""
        return None

    def fixes(self, repo: RepoContext, findings: list[Finding]) -> list[Patch]:
        """All fix variants (default: the single one from `fix`). The user picks at most one."""
        patch = self.fix(repo, findings)
        return [patch] if patch is not None else []

    def finding(
        self,
        message: str,
        *,
        title: str | None = None,
        severity: Severity | None = None,
        path: str | None = None,
        line: int | None = None,
        commit: str | None = None,
        commit_date: datetime | None = None,
        snippet: str | None = None,
        kind: str | None = None,
        key: str = "",
        fixable: bool | None = None,
        confidence: Confidence = Confidence.CERTAIN,
        **data: Any,
    ) -> Finding:
        return Finding(
            check_id=self.id,
            severity=severity or self.severity,
            category=self.category,
            title=title or self.title,
            message=message,
            confidence=confidence,
            location=Location(path=path, line=line, commit=commit, commit_date=commit_date),
            snippet=snippet,
            kind=kind,
            fixable=self.fixable if fixable is None else fixable,
            key=key,
            data=data,
        )

    def incomplete(self, what: str, *, part: str = "", severity: Severity | None = None) -> Finding:
        """An "incomplete scan" finding – the check hit a time limit or could not get through a part.

        `part` tells apart several such findings of one check (stable key for the allowlist).
        For a security check the default severity is MED (Security category): a repo "without
        findings" must not look clean then, because the unchecked part could hide secrets.
        `severity=LOW` is passed by a check whose incompleteness hides no finding (it reports them already).
        """
        security = self.category is Category.SECURITY
        return Finding(
            check_id=INCOMPLETE_ID,
            severity=severity or (Severity.MEDIUM if security else Severity.LOW),
            category=Category.SECURITY if security else Category.MAINTENANCE,
            title="Incomplete scan",
            message=f"{self.id}: {what}",
            key=f"{self.id}:{part}" if part else self.id,
        )

    def unparsable(self, paths: list[str], *, severity: Severity | None = None) -> Finding:
        """`scan-incomplete` for files that cannot be parsed (#191).

        A file with conflict markers or a typo would otherwise look clean, even though the check
        never saw its content.
        """
        shown = ", ".join(paths[:5]) + (" …" if len(paths) > 5 else "")
        finding = self.incomplete(
            f"cannot be parsed ({len(paths)}), the content was not fully checked: {shown}",
            part="unparsable",
            severity=severity,
        )
        finding.data["files"] = paths[:50]
        return finding


INCOMPLETE_ID = "scan-incomplete"
UNSAFE_OWNERSHIP_ID = "unsafe-ownership"


REGISTRY: dict[str, type[Check]] = {}


def register[C: type[Check]](cls: C) -> C:
    if cls.id in REGISTRY and REGISTRY[cls.id] is not cls:
        raise ValueError(f"duplicate check id: {cls.id}")
    REGISTRY[cls.id] = cls
    return cls


def ensure_loaded() -> None:
    import importlib
    import pkgutil

    import repo_doctor.checks as pkg

    for mod in pkgutil.iter_modules(pkg.__path__):
        if not mod.name.startswith("_") and mod.name != "base":
            importlib.import_module(f"{pkg.__name__}.{mod.name}")


def all_checks() -> list[Check]:
    ensure_loaded()
    order = {c: i for i, c in enumerate(Category)}
    return [cls() for cls in sorted(REGISTRY.values(), key=lambda c: (order[c.category], c.id))]


def get_check(check_id: str) -> Check | None:
    ensure_loaded()
    cls = REGISTRY.get(check_id)
    return cls() if cls else None


def check_ids() -> list[str]:
    return [c.id for c in all_checks()]


def select_checks(
    only: list[str] | None = None, skip: list[str] | None = None, disabled: list[str] | None = None
) -> list[Check]:
    checks = all_checks()
    known = {c.id for c in checks}
    for name in [*(only or []), *(skip or [])]:
        if name not in known:
            raise KeyError(name)
    if only:
        checks = [c for c in checks if c.id in only]
    excluded = set(skip or []) | set(disabled or [])
    return [c for c in checks if c.id not in excluded]


Predicate = Callable[[str], bool]
