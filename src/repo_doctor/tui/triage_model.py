"""Pure Dashboard logic: filters, sorting and grouping (no dependency on Textual)."""

from __future__ import annotations

from collections.abc import Collection, Mapping
from dataclasses import dataclass, field
from typing import Literal

from repo_doctor.checks.duplicates import remote_key
from repo_doctor.models import Category, RepoResult, ScanResult, Severity
from repo_doctor.scoring import Band, band, sort_score
from repo_doctor.tui.util import git_state

SORT_COLUMNS: tuple[str, ...] = ("score", "name", "high", "medium", "low", "git", "forge", "pulse")
SORT_LABELS = {
    "score": "score",
    "name": "name",
    "high": "▲",
    "medium": "◆",
    "low": "●",
    "git": "git",
    "forge": "hosting",
    "pulse": "activity",
}
GroupBy = Literal["triage", "root", "forge", "remote"]
GROUP_LABELS = {"triage": "triage", "root": "folder", "forge": "hosting", "remote": "remote"}


@dataclass
class Filters:
    min_severity: Severity | None = None
    problems_only: bool = False
    category: Category | None = None
    root: str | None = None
    forge: str | None = None  # "-" = no remote
    query: str = ""

    def active(self) -> bool:
        return bool(
            self.min_severity
            or self.problems_only
            or self.category
            or self.root
            or self.forge
            or self.query
        )


@dataclass
class Group:
    key: str
    label: str
    repos: list[RepoResult]
    note: str = ""
    band: Band | None = None
    ignored: bool = False  # group of ignored repos (#299): greyed out


IGNORED_KEY = "ignored"


@dataclass
class TriageState:
    sort: str = "score"
    reverse: bool = False
    group_by: GroupBy = "triage"
    filters: Filters = field(default_factory=Filters)
    collapsed: set[str] = field(default_factory=set)


def forge_key(repo: RepoResult) -> str:
    return repo.forge or "-"


def matches(repo: RepoResult, f: Filters) -> bool:
    if f.problems_only and not repo.findings:
        return False
    # severity as for groups: a HIGH guess is MED (#252, #285), filter HIGH = group HIGH
    if f.min_severity and not any(
        x.band_severity.rank >= f.min_severity.rank for x in repo.findings
    ):
        return False
    if f.category and not any(x.category is f.category for x in repo.findings):
        return False
    if f.root and repo.root != f.root:
        return False
    if f.forge and forge_key(repo) != f.forge:
        return False
    if f.query:
        q = f.query.lower()
        hay = (
            [repo.name, repo.path]
            + [x.check_id for x in repo.findings]
            + [x.message for x in repo.findings]
        )
        if not any(q in h.lower() for h in hay):
            return False
    return True


def sort_key(repo: RepoResult, column: str) -> tuple[object, ...]:
    c = repo.counts()
    score = sort_score(repo.score)  # repo without a score goes last
    keys: dict[str, object] = {
        "score": score,
        "name": repo.name.lower(),
        "high": -c[Severity.HIGH],
        "medium": -c[Severity.MEDIUM],
        "low": -c[Severity.LOW],
        "git": git_state(repo),
        "forge": forge_key(repo),
        # newest commit on top, repo without commits last
        "pulse": -repo.state.last_commit.timestamp() if repo.state.last_commit else float("inf"),
    }
    # with an equal score the repo with more serious findings is higher
    return (
        keys[column],
        score,
        -c[Severity.HIGH],
        -c[Severity.MEDIUM],
        -c[Severity.LOW],
        repo.name.lower(),
    )


def build_groups(
    result: ScanResult,
    state: TriageState,
    forge_labels: Mapping[str, str] | None = None,
    ignored: Collection[str] = (),
) -> list[Group]:
    """Dashboard groups. Ignored repos (`ignored`, paths) are in their own group in triage
    below NO FINDINGS (#299); in the other groupings they stay in place (only greyed out)."""
    repos = [r for r in result.repos if matches(r, state.filters)]
    repos.sort(key=lambda r: sort_key(r, state.sort), reverse=state.reverse)
    groups: dict[str, Group] = {}
    if state.group_by == "triage":
        for b in Band:
            groups[b.value] = Group(b.value, b.label, [], "", b)
            if b is Band.NONE:
                groups[IGNORED_KEY] = Group(
                    IGNORED_KEY, "IGNORED", [], "display only, still scanned", ignored=True
                )
        for r in repos:
            groups[IGNORED_KEY if r.path in ignored else band(r).value].repos.append(r)
        unchecked = groups[Band.UNCHECKED.value]
        if unchecked.repos:
            unchecked.note = (
                "foreign owner – see finding"
                if all(r.untrusted_owner for r in unchecked.repos)
                else "the reason is on the repo card"
            )
        return [g for g in groups.values() if g.repos]
    for r in repos:
        if state.group_by == "remote":
            key = remote_key(r) or ("?" if r.remotes else "-")
        else:
            key = r.root if state.group_by == "root" else forge_key(r)
        label = {"-": "no remote", "?": "unknown remote"}.get(key, key)
        if state.group_by == "forge":
            label = (forge_labels or {}).get(key, label)
        groups.setdefault(
            key, Group(key, label.upper() if state.group_by == "forge" else label, [])
        ).repos.append(r)
    return sorted(groups.values(), key=lambda g: g.label.lower())
