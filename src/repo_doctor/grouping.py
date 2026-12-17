"""Seskupení stejných nálezů (#255): téže kontroly a téhož pravidla do jednoho řádku.

Seskupení je jen pro zobrazení – jednotlivé nálezy, jejich otisky (allowlist) i skóre
zůstávají beze změny. Pravidlo je `kind` nálezu spolu s jeho názvem; kontrola bez `kind`
má pravidlo jedno pro každý název nálezu."""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass

from repo_doctor.models import Category, Confidence, Finding, Severity


@dataclass(frozen=True)
class FindingGroup:
    """Dva a víc nálezů téže kontroly a téhož pravidla."""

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
        """Klíč skupiny v rámci jednoho výsledku skenu (jen pro zobrazení, neukládá se)."""
        return group_key(self.first)

    @property
    def severity(self) -> Severity:
        """Nejzávažnější nález skupiny."""
        return max((f.severity for f in self.findings), key=lambda s: s.rank)

    @property
    def band_severity(self) -> Severity:
        return max((f.band_severity for f in self.findings), key=lambda s: s.rank)

    @property
    def mixed_severity(self) -> bool:
        return len({f.severity for f in self.findings}) > 1

    @property
    def confidence(self) -> Confidence | None:
        """Společná jistota všech nálezů, nebo None, když se liší."""
        values = {f.confidence for f in self.findings}
        return values.pop() if len(values) == 1 else None

    @property
    def fixable(self) -> bool:
        """Léčba opraví aspoň jeden nález skupiny."""
        return any(f.fixable for f in self.findings)

    @property
    def all_fixable(self) -> bool:
        return all(f.fixable for f in self.findings)


Item = Finding | FindingGroup


def group_key(f: Finding) -> str:
    """Kontrola a pravidlo nálezu: `kind` a název nálezu (akce a volaný workflow mají stejný
    `kind`, ale jiný název – jsou to dvě pravidla)."""
    return "\0".join((f.check_id, f.kind or "", f.title))


def group(findings: Iterable[Finding], *, min_size: int = 2) -> list[Item]:
    """Nálezy v původním pořadí; stejné (kontrola a pravidlo) od `min_size` výš jako skupina
    na místě prvního z nich. Pořadí nálezů ve skupině zůstává."""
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
    """Jen skupiny (pro JSON report)."""
    return [i for i in group(findings, min_size=min_size) if isinstance(i, FindingGroup)]


def ordered(findings: Iterable[Finding]) -> list[Finding]:
    """Pořadí nálezů v reportech: od nejzávažnějšího, pak podle kontroly."""
    return sorted(findings, key=lambda f: (-f.severity.rank, f.check_id))
