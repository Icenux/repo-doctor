"""Reasons for hiding findings and statistics of noisy rules (#257).

Computed only from the allowlist entries in the config – nothing is sent anywhere.
"""

from __future__ import annotations

from collections import Counter
from collections.abc import Iterable
from dataclasses import dataclass, field

from repo_doctor.config import ALLOW_KINDS, AllowEntry, AllowKind

KIND_LABELS: dict[str, str] = {
    "false_positive": "false positive",
    "accepted_risk": "accepted risk",
    "test_data": "test data",
}


def kind_label(kind: AllowKind | None) -> str:
    """Description of the reason kind; an older entry without a kind is "—"."""
    return KIND_LABELS[kind] if kind else "—"


@dataclass(frozen=True)
class AllowStats:
    total: int = 0
    # number of entries per reason kind; None = older entry or custom reason
    by_kind: dict[AllowKind | None, int] = field(default_factory=dict)
    # checks most often hidden as false positives: (check id, count), most frequent first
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
    """ "secrets-tree 2×, stashes 1×" – the noisiest checks on one line."""
    parts = [f"{check} {n}×" for check, n in stats.noisy[:limit]]
    if len(stats.noisy) > limit:
        parts.append("…")
    return ", ".join(parts)
