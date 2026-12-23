"""Repository score (0–100) and triage bands."""

from __future__ import annotations

import math
from collections.abc import Iterable
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from enum import StrEnum

from repo_doctor.models import Finding, RepoResult, Severity

PENALTY = {Severity.HIGH: 25, Severity.MEDIUM: 9, Severity.LOW: 3}
# Each check can lower the score by at most this much (ten LOW findings of one check ≠ disaster).
# There is one cap per check, by its most severe finding (#255): findings of the same check
# split between MED and LOW therefore cost no more than if they were all MED.
PER_CHECK_CAP = {Severity.HIGH: 50, Severity.MEDIUM: 18, Severity.LOW: 6}
# Down to 30 points the score is 100 − deduction. Below that it only approaches zero (#37), so
# repos with many serious findings still differ and none gets 0. The transition is continuous
# with the same slope.
LINEAR_FLOOR = 30


def _charges(findings: Iterable[Finding]) -> list[tuple[Finding, int]]:
    """Deduction of each finding, with the check's cap.

    There is one cap per check, by its most severe finding (#255); findings are deducted from
    the most severe, less severe ones only fill up the cap. Among equally severe ones, those
    that set the band are deducted first: a guessed HIGH of the same check then only fills up
    the cap and the check's deduction stays the same (#252)."""
    items = list(findings)
    cap: dict[str, int] = {}
    for f in items:
        cap[f.check_id] = max(cap.get(f.check_id, 0), PER_CHECK_CAP[f.severity])
    used: dict[str, int] = {}
    out: list[tuple[Finding, int]] = []
    for f in sorted(items, key=lambda f: (-f.severity.rank, not f.sets_band)):
        spent = used.get(f.check_id, 0)
        lost = max(0, min(PENALTY[f.severity], cap[f.check_id] - spent))
        used[f.check_id] = spent + lost
        out.append((f, lost))
    return out


def _high(f: Finding) -> bool:
    """A HIGH finding that drops the score into the 1–39 band (certain or likely, #252)."""
    return f.severity is Severity.HIGH and f.sets_band


def _guessed(f: Finding) -> bool:
    """A HIGH finding with confidence "guess": deducts points like HIGH, does not set the band (#252)."""
    return f.severity is Severity.HIGH and not f.sets_band


def penalty(findings: Iterable[Finding]) -> int:
    """Total point deduction (sum over checks, each limited by its cap)."""
    return sum(lost for _f, lost in _charges(findings))


def breakdown(findings: Iterable[Finding]) -> dict[Severity, tuple[int, int]]:
    """Score breakdown for the repo card (#216): severity → (finding count, capped deduction).

    Guessed HIGHs (#252) are not here – their deduction adds up with MED and LOW, see
    `guessed_high`."""
    charges = [(f, lost) for f, lost in _charges(findings) if not _guessed(f)]
    return {
        sev: (
            sum(1 for f, _lost in charges if f.severity is sev),
            sum(lost for f, lost in charges if f.severity is sev),
        )
        for sev in Severity
    }


def guessed_high(findings: Iterable[Finding]) -> tuple[int, int]:
    """HIGH findings with confidence "guess": (count, deduction). They do not drop the repo into the 1–39 band (#252)."""
    guesses = [lost for f, lost in _charges(findings) if _guessed(f)]
    return len(guesses), sum(guesses)


# The score separates serious problems from minor ones (#197): a repo without a HIGH finding has
# 40–100, a repo with a HIGH finding (secret, vulnerability…) 1–39. Deductions for MED and LOW
# add up with diminishing effect (they only approach MINOR_MAX), so even many minor issues do not
# drop a repo below 40. A HIGH finding with confidence "guess" (#252) adds up with them: it
# deducts points but does not drop the repo into the 1–39 band.
MINOR_MAX = 60
HIGH_BAND_TOP = 39


def _minor(lost: int) -> int:
    return round(MINOR_MAX * (1 - math.exp(-lost / MINOR_MAX)))


def _curve(lost: int) -> int:
    if lost <= 100 - LINEAR_FLOOR:
        return 100 - lost
    # hyperbola 900 / (deduction − 40): at 70 it gives 30 with slope −1, then only approaches zero
    tail = LINEAR_FLOOR**2 / (lost - (100 - 2 * LINEAR_FLOOR))
    return max(1, round(tail))


@dataclass(frozen=True)
class Deductions:
    """What the score is made of (#230) – for the repo card, so the breakdown matches the result.

    `high` is the deduction for certain and likely HIGHs (with check caps), `minor_raw` the
    deduction for MED, LOW and guessed HIGHs (#252, with check caps) and `minor` the same with
    diminishing effect (it only approaches MINOR_MAX); `guessed` is the part of `minor_raw` for
    guessed HIGHs. Without a certain HIGH the score is exactly 100 − `minor`; with one, the total
    deduction is mapped into the 1–HIGH_BAND_TOP band."""

    high: int
    minor_raw: int
    minor: int
    guessed: int = 0


def deductions(findings: Iterable[Finding]) -> Deductions:
    charges = _charges(findings)
    raw = sum(lost for f, lost in charges if not _high(f))
    return Deductions(
        high=sum(lost for f, lost in charges if _high(f)),
        minor_raw=raw,
        minor=_minor(raw),
        guessed=sum(lost for f, lost in charges if _guessed(f)),
    )


def score(findings: Iterable[Finding]) -> int:
    d = deductions(findings)
    high, minor = d.high, d.minor
    if not high:
        return 100 - minor
    # with a HIGH finding: 100 − deduction (at most 75) mapped linearly into the 1–39 band
    raw = _curve(high + minor)
    top = 100 - PENALTY[Severity.HIGH]
    return max(1, round(1 + (min(raw, top) - 1) * (HIGH_BAND_TOP - 1) / (top - 1)))


class Band(StrEnum):
    """Triage group: by the repo's most severe finding (#73)."""

    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    NONE = "none"
    UNCHECKED = "unchecked"

    @property
    def label(self) -> str:
        return {
            "high": "HIGH",
            "medium": "MED",
            "low": "LOW",
            "none": "NO FINDINGS",
            "unchecked": "CANNOT BE CHECKED",
        }[self.value]

    @property
    def order(self) -> int:
        return list(Band).index(self)


def is_no_pulse(repo: RepoResult, days: int = 90, now: datetime | None = None) -> bool:
    last = repo.state.last_commit
    if last is None:
        return repo.state.commit_count == 0 and repo.state.head is None
    now = now or datetime.now(UTC)
    return now - last > timedelta(days=days)


def band(repo: RepoResult) -> Band:
    """Group by the most severe finding; a repo without a score (could not be checked) is separate.

    A HIGH finding with confidence "guess" counts as MED (#252), so the group matches the score."""
    if repo.score is None:
        return Band.UNCHECKED
    return {
        Severity.HIGH: Band.HIGH,
        Severity.MEDIUM: Band.MEDIUM,
        Severity.LOW: Band.LOW,
        None: Band.NONE,
    }[repo.worst_band]


SPARK = "▁▂▃▄▅▆▇█"


def sparkline(values: list[int], width: int | None = None) -> str:
    """Sparkline from values; with `width` the values are summed into `width` buckets."""
    if width is not None and values and len(values) != width:
        buckets = [0] * width
        for i, v in enumerate(values):
            buckets[min(width - 1, i * width // len(values))] += v
        values = buckets
    if not values:
        return ""
    top = max(values)
    if top <= 0:
        return SPARK[0] * len(values)
    return "".join(SPARK[min(7, round(v / top * 7))] if v else SPARK[0] for v in values)


def sort_score(score_value: int | None) -> int:
    """Ascending sort by score; a repo without a score goes last."""
    return 101 if score_value is None else score_value


def score_label(score_value: int | None) -> str:
    """Score for display; a repo that could not be checked shows "–"."""
    return "–" if score_value is None else str(score_value)


def gauge(score_value: int | None, blocks: int = 5) -> str:
    if score_value is None:
        return "·" * blocks
    filled = max(0, min(blocks, round(score_value / 100 * blocks)))
    if score_value > 0 and filled == 0:
        filled = 1
    return "█" * filled + "░" * (blocks - filled)
