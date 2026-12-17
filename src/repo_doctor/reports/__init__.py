"""Reporty výsledků skenu: Markdown, JSON (verzované schéma) a samostatné HTML."""

from __future__ import annotations

from datetime import datetime
from typing import Literal

from repo_doctor.grouping import FindingGroup
from repo_doctor.i18n import _
from repo_doctor.masking import redact
from repo_doctor.models import Confidence, Finding, ScanResult

ReportFormat = Literal["md", "json", "html"]
FORMATS: tuple[ReportFormat, ...] = ("md", "json", "html")


def local_time(when: datetime) -> str:
    """Čas skenu v místní zóně i s jejím označením (např. `2026-10-01 16:20 CEST`)."""
    local = when.astimezone()
    zone = local.strftime("%Z") or local.strftime("%z")
    return f"{local:%Y-%m-%d %H:%M} {zone}".strip()


def visibility_label(visibility: str) -> str:
    """`◉ veřejné` / `○ privátní` (prázdné, když hosting viditelnost neřekl)."""
    if visibility == "public":
        return _("◉ veřejné")
    if visibility == "private":
        return _("○ privátní")
    return ""


def confidence_note(f: Finding) -> str:
    """Jistota u závažnosti (#252): „ · odhad“, „ · pravděpodobný“; jistý nález nic nepřidává."""
    return "" if f.confidence is Confidence.CERTAIN else f" · {f.confidence.label}"


def group_confidence_note(g: FindingGroup) -> str:
    """Jistota u skupiny (#255): jen když je u všech nálezů stejná, jinak ji nese každé místo."""
    c = g.confidence
    return "" if c is None or c is Confidence.CERTAIN else f" · {c.label}"


def place_note(f: Finding, g: FindingGroup) -> str:
    """Co se u místa ve skupině liší od skupiny: závažnost, jistota, oprava léčbou."""
    parts = []
    if g.mixed_severity:
        parts.append(f.severity.short)
    if g.confidence is None and f.confidence is not Confidence.CERTAIN:
        parts.append(f.confidence.label)
    if f.fixable and not g.all_fixable:
        parts.append("✓")
    return f" ({', '.join(parts)})" if parts else ""


def confidence_legend() -> str:
    """Vysvětlivka jistoty do patičky reportu (#252)."""
    return _(
        "Jistota: bez označení = jistý nález; „{likely}“ = obecné pravidlo nebo nejasný obsah; „{guess}“ = nejspíš ukázka nebo nevinné hodnoty – strhne body, ale repo do pásma HIGH (skóre 1–39) nedá."
    ).format(likely=Confidence.LIKELY.label, guess=Confidence.GUESS.label)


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
    else:  # pragma: no cover - chráněno typem
        raise ValueError(fmt)
    # Obrana do hloubky: i kdyby se tajemství někudy dostalo do textu, zaregistrované se zamaskuje.
    return redact(text)
