"""Scan result reports: Markdown, JSON (versioned schema) and self-contained HTML."""

from __future__ import annotations

from datetime import datetime
from typing import Literal

from repo_doctor.grouping import FindingGroup
from repo_doctor.masking import redact
from repo_doctor.models import Confidence, Finding, ScanResult

ReportFormat = Literal["md", "json", "html"]
FORMATS: tuple[ReportFormat, ...] = ("md", "json", "html")


def local_time(when: datetime) -> str:
    """Scan time in the local zone including its name (e.g. `2026-10-01 16:20 CEST`)."""
    local = when.astimezone()
    zone = local.strftime("%Z") or local.strftime("%z")
    return f"{local:%Y-%m-%d %H:%M} {zone}".strip()


def visibility_label(visibility: str) -> str:
    """`◉ public` / `○ private` (empty when the hosting did not report visibility)."""
    if visibility == "public":
        return "◉ public"
    if visibility == "private":
        return "○ private"
    return ""


def confidence_note(f: Finding) -> str:
    """Confidence next to severity (#252): " · guess", " · likely"; a certain finding adds nothing."""
    return "" if f.confidence is Confidence.CERTAIN else f" · {f.confidence.label}"


def group_confidence_note(g: FindingGroup) -> str:
    """Confidence of a group (#255): only when all findings share it, otherwise each place carries it."""
    c = g.confidence
    return "" if c is None or c is Confidence.CERTAIN else f" · {c.label}"


def place_note(f: Finding, g: FindingGroup) -> str:
    """What differs between a place and its group: severity, confidence, fix by treatment."""
    parts = []
    if g.mixed_severity:
        parts.append(f.severity.short)
    if g.confidence is None and f.confidence is not Confidence.CERTAIN:
        parts.append(f.confidence.label)
    if f.fixable and not g.all_fixable:
        parts.append("✓")
    return f" ({', '.join(parts)})" if parts else ""


def confidence_legend() -> str:
    """Confidence legend for the report footer (#252)."""
    return f"Confidence: no mark = certain finding; “{Confidence.LIKELY.label}” = generic rule or unclear content; “{Confidence.GUESS.label}” = most likely an example or innocent values – it deducts points but does not put the repo into the HIGH band (score 1–39)."


def render(
    result: ScanResult, fmt: ReportFormat, *, no_pulse_days: int = 90, now: datetime | None = None
) -> str:
    from repo_doctor.reports import html, jsonreport, markdown

    if fmt == "md":
        text = markdown.render(result, no_pulse_days=no_pulse_days, now=now)
    elif fmt == "json":
        text = jsonreport.render(result, no_pulse_days=no_pulse_days, now=now)
    elif fmt == "html":
        text = html.render(result, no_pulse_days=no_pulse_days, now=now)
    else:  # pragma: no cover - guarded by the type
        raise ValueError(fmt)
    # Defence in depth: even if a secret somehow got into the text, registered ones are masked.
    return redact(text)
