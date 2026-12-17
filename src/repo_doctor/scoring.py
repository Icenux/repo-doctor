"""Skóre repozitáře (0–100) a triážní pásma."""

from __future__ import annotations

import math
from collections.abc import Iterable
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from enum import StrEnum

from repo_doctor.i18n import _
from repo_doctor.models import Finding, RepoResult, Severity

PENALTY = {Severity.HIGH: 25, Severity.MEDIUM: 9, Severity.LOW: 3}
# Každá kontrola může skóre srazit nejvýš o tolik (deset LOW nálezů jedné kontroly ≠ katastrofa).
# Strop je jeden na kontrolu podle jejího nejzávažnějšího nálezu (#255): nálezy téže kontroly
# rozdělené mezi MED a LOW tak nesrazí víc, než kdyby byly všechny MED.
PER_CHECK_CAP = {Severity.HIGH: 50, Severity.MEDIUM: 18, Severity.LOW: 6}
# Do 30 bodů platí 100 − srážka. Níž se skóre jen blíží nule (#37), aby se repa s mnoha
# vážnými nálezy dál lišila a žádné nemělo 0. Přechod je spojitý a se stejným sklonem.
LINEAR_FLOOR = 30


def _charges(findings: Iterable[Finding]) -> list[tuple[Finding, int]]:
    """Srážka každého nálezu se stropem kontroly.

    Strop je jeden na kontrolu, podle jejího nejzávažnějšího nálezu (#255); nálezy se
    strhávají od nejzávažnějšího, méně závažné strop jen doplní. Ze stejně závažných se
    první strhávají ty, které určují pásmo: HIGH odhad téže kontroly tak strop jen doplní
    a srážka kontroly zůstane stejná (#252)."""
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
    """HIGH nález, který srazí skóre do pásma 1–39 (jistý nebo pravděpodobný, #252)."""
    return f.severity is Severity.HIGH and f.sets_band


def _guessed(f: Finding) -> bool:
    """HIGH nález s jistotou „odhad“: body strhne jako HIGH, pásmo neurčí (#252)."""
    return f.severity is Severity.HIGH and not f.sets_band


def penalty(findings: Iterable[Finding]) -> int:
    """Celková srážka bodů (součet za kontroly, každá omezená stropem)."""
    return sum(lost for _f, lost in _charges(findings))


def breakdown(findings: Iterable[Finding]) -> dict[Severity, tuple[int, int]]:
    """Rozpad skóre pro kartu repa (#216): severity → (počet nálezů, srážka bodů se stropy).

    HIGH odhady (#252) tu nejsou – srážka za ně se sčítá s MED a LOW, viz `guessed_high`."""
    charges = [(f, lost) for f, lost in _charges(findings) if not _guessed(f)]
    return {
        sev: (
            sum(1 for f, _lost in charges if f.severity is sev),
            sum(lost for f, lost in charges if f.severity is sev),
        )
        for sev in Severity
    }


def guessed_high(findings: Iterable[Finding]) -> tuple[int, int]:
    """HIGH nálezy s jistotou „odhad“: (počet, srážka). Do pásma 1–39 repo nesrazí (#252)."""
    guesses = [lost for f, lost in _charges(findings) if _guessed(f)]
    return len(guesses), sum(guesses)


# Skóre odděluje vážné problémy od drobností (#197): repo bez HIGH nálezu má 40–100, repo
# s HIGH nálezem (tajemství, zranitelnost…) 1–39. Srážky za MED a LOW se sčítají se
# zpomalením (k MINOR_MAX se jen blíží), takže ani mnoho drobností repo nesrazí pod 40.
# HIGH nález s jistotou „odhad“ (#252) se sčítá s nimi: body strhne, do pásma 1–39 ne.
MINOR_MAX = 60
HIGH_BAND_TOP = 39


def _minor(lost: int) -> int:
    return round(MINOR_MAX * (1 - math.exp(-lost / MINOR_MAX)))


def _curve(lost: int) -> int:
    if lost <= 100 - LINEAR_FLOOR:
        return 100 - lost
    # hyperbola 900 / (srážka − 40): v bodě 70 dává 30 se sklonem −1, k nule se jen blíží
    tail = LINEAR_FLOOR**2 / (lost - (100 - 2 * LINEAR_FLOOR))
    return max(1, round(tail))


@dataclass(frozen=True)
class Deductions:
    """Z čeho se skóre skládá (#230) – pro kartu repa, aby rozpad odpovídal výpočtu.

    `high` je srážka za jisté a pravděpodobné HIGH (se stropy kontrol), `minor_raw` srážka
    za MED, LOW a HIGH odhady (#252, se stropy kontrol) a `minor` totéž po zpomalení
    (k MINOR_MAX se jen blíží); `guessed` je část `minor_raw` za HIGH odhady. Bez jistého
    HIGH je skóre přesně 100 − `minor`; s ním se celková srážka převede do pásma
    1–HIGH_BAND_TOP."""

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
    # s HIGH nálezem: 100 − srážka (nejvýš 75) lineárně do pásma 1–39
    raw = _curve(high + minor)
    top = 100 - PENALTY[Severity.HIGH]
    return max(1, round(1 + (min(raw, top) - 1) * (HIGH_BAND_TOP - 1) / (top - 1)))


class Band(StrEnum):
    """Skupina v triáži: podle nejzávažnějšího nálezu repa (#73)."""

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
            "none": _("BEZ NÁLEZŮ"),
            "unchecked": _("NELZE ZKONTROLOVAT"),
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
    """Skupina podle nejzávažnějšího nálezu; repo bez skóre (nešlo zkontrolovat) je zvlášť.

    HIGH nález s jistotou „odhad“ se počítá jako MED (#252), aby skupina odpovídala skóre."""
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
    """Sparkline z hodnot; při `width` se hodnoty sečtou do `width` košů."""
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
    """Řazení vzestupně podle skóre; repo bez skóre až na konec."""
    return 101 if score_value is None else score_value


def score_label(score_value: int | None) -> str:
    """Skóre k zobrazení; repo, které nešlo zkontrolovat, má „–“."""
    return "–" if score_value is None else str(score_value)


def gauge(score_value: int | None, blocks: int = 5) -> str:
    if score_value is None:
        return "·" * blocks
    filled = max(0, min(blocks, round(score_value / 100 * blocks)))
    if score_value > 0 and filled == 0:
        filled = 1
    return "█" * filled + "░" * (blocks - filled)
