"""Důvody skrytí nálezů a statistika hlučných pravidel (#257).

Počítá se jen ze záznamů allowlistu v konfiguraci – nic se nikam neodesílá.
"""

from __future__ import annotations

from collections import Counter
from collections.abc import Iterable
from dataclasses import dataclass, field

from repo_doctor.config import ALLOW_KINDS, AllowEntry, AllowKind
from repo_doctor.i18n import N_, _

KIND_LABELS: dict[str, str] = {
    "false_positive": N_("planý poplach"),
    "accepted_risk": N_("přijaté riziko"),
    "test_data": N_("testovací data"),
}


def kind_label(kind: AllowKind | None) -> str:
    """Popis druhu důvodu; starší záznam bez druhu je „—“."""
    return _(KIND_LABELS[kind]) if kind else "—"


@dataclass(frozen=True)
class AllowStats:
    total: int = 0
    # počet záznamů podle druhu důvodu; None = starší záznam nebo vlastní důvod
    by_kind: dict[AllowKind | None, int] = field(default_factory=dict)
    # kontroly nejčastěji skrývané jako plané: (id kontroly, počet), od nejčastější
    noisy: list[tuple[str, int]] = field(default_factory=list)


def allow_stats(entries: Iterable[AllowEntry]) -> AllowStats:
    items = list(entries)
    kinds: dict[AllowKind | None, int] = dict.fromkeys((*ALLOW_KINDS, None), 0)
    for e in items:
        kinds[e.kind] += 1
    noisy = Counter(e.check for e in items if e.kind == "false_positive" and e.check)
    ranked = sorted(noisy.items(), key=lambda kv: (-kv[1], kv[0]))
    return AllowStats(total=len(items), by_kind=kinds, noisy=ranked)


def noisy_summary(stats: AllowStats, limit: int = 5) -> str:
    """„secrets-tree 2×, stashes 1×“ – nejhlučnější kontroly na jeden řádek."""
    parts = [f"{check} {n}×" for check, n in stats.noisy[:limit]]
    if len(stats.noisy) > limit:
        parts.append("…")
    return ", ".join(parts)
