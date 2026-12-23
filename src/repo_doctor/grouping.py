"""Grouping of identical findings (#255): same check and same rule in one row.

Grouping is for display only – individual findings, their fingerprints (allowlist) and the score
stay unchanged. The rule is the finding's `kind` together with its title; a check without `kind`
has one rule per finding title."""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass

from repo_doctor.models import Category, Confidence, Finding, Severity


@dataclass(frozen=True)
class FindingGroup:
    """Two or more findings of the same check and the same rule."""

    findings: tuple[Finding, ...]

    @property
    def first(self) -> Finding:
        return self.findings[0]

    @property
    def check_id(self) -> str:
        return self.first.check_id

    @property
    def kind(self) -> str | None:
        return self.first.kind

    @property
    def title(self) -> str:
        return self.first.title

    @property
    def category(self) -> Category:
        return self.first.category

    @property
    def count(self) -> int:
        return len(self.findings)

    @property
    def key(self) -> str:
        """Group key within one scan result (display only, never stored)."""
        return group_key(self.first)

    @property
    def severity(self) -> Severity:
        """The most severe finding of the group."""
        return max((f.severity for f in self.findings), key=lambda s: s.rank)

    @property
    def band_severity(self) -> Severity:
        return max((f.band_severity for f in self.findings), key=lambda s: s.rank)

    @property
    def mixed_severity(self) -> bool:
        return len({f.severity for f in self.findings}) > 1

    @property
    def confidence(self) -> Confidence | None:
        """The confidence shared by all findings, or None when they differ."""
        values = {f.confidence for f in self.findings}
        return values.pop() if len(values) == 1 else None

    @property
    def fixable(self) -> bool:
        """The fix repairs at least one finding of the group."""
        return any(f.fixable for f in self.findings)

    @property
    def all_fixable(self) -> bool:
        return all(f.fixable for f in self.findings)


Item = Finding | FindingGroup


def group_key(f: Finding) -> str:
    """Check and rule of a finding: `kind` and finding title (an action and a called workflow
    share the same `kind` but have different titles – they are two rules)."""
    return "\0".join((f.check_id, f.kind or "", f.title))


def group(findings: Iterable[Finding], *, min_size: int = 2) -> list[Item]:
    """Findings in their original order; identical ones (check and rule), `min_size` or more,
    become a group in place of the first of them. Order within the group is kept."""
    items = list(findings)
    members: dict[str, list[Finding]] = {}
    for f in items:
        members.setdefault(group_key(f), []).append(f)
    out: list[Item] = []
    seen: set[str] = set()
    for f in items:
        key = group_key(f)
        same = members[key]
        if len(same) < min_size:
            out.append(f)
        elif key not in seen:
            seen.add(key)
            out.append(FindingGroup(tuple(same)))
    return out


def groups(findings: Iterable[Finding], *, min_size: int = 2) -> list[FindingGroup]:
    """Groups only (for the JSON report)."""
    return [i for i in group(findings, min_size=min_size) if isinstance(i, FindingGroup)]


def ordered(findings: Iterable[Finding]) -> list[Finding]:
    """Order of findings in reports: most severe first, then by check."""
    return sorted(findings, key=lambda f: (-f.severity.rank, f.check_id))
