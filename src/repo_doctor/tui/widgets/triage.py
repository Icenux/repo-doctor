"""Řádky triáže: proužek, měřič skóre, počty severit, git stav, hosting, viditelnost a aktivita."""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta

from rich.style import Style
from rich.text import Text

from repo_doctor.checks.base import INCOMPLETE_ID
from repo_doctor.czech import more
from repo_doctor.i18n import _
from repo_doctor.models import Category, RepoResult, Severity
from repo_doctor.scoring import Band, band, gauge, score_label
from repo_doctor.tui.theme import Palette
from repo_doctor.tui.triage_model import Group
from repo_doctor.tui.util import git_state, pad, short_age

BAND_COLOR = {
    Band.HIGH: "high",
    Band.MEDIUM: "med",
    Band.LOW: "low",
    Band.NONE: "ok",
    Band.UNCHECKED: "muted",
}

AGE_W = 11  # „před 3 týd“, „bez commitu“
COMMITS_W = 14  # „POSLEDNÍ MĚSÍC“: počet commitů za 30 dní, zarovnaný doprava
ACT_W = AGE_W + 1 + COMMITS_W
GIT_W = 20
HOST_W = 11
VIS_W = 11  # „VIDITELNOST“, „soukromé“
COUNTS_W = 8  # "12 12 12"


@dataclass(frozen=True)
class Columns:
    width: int
    show_activity: bool
    show_host: bool

    @property
    def name_w(self) -> int:
        fixed = 1 + 1 + 3 + 1 + 5 + 2 + 1 + COUNTS_W + 3 + GIT_W
        if self.show_host:
            fixed += 1 + HOST_W + 1 + VIS_W
        if self.show_activity:
            fixed += 1 + ACT_W + 1
        return max(8, self.width - fixed)


def header_text(cols: Columns, p: Palette) -> Text:
    style = Style(color=p.muted, bold=True)
    t = Text(" ", style=style)  # nad proužkem „▌“; SKÓRE začíná nad číslem
    t.append(pad(_("SKÓRE"), 9))
    t.append("  ")
    t.append(pad(_("REPOZITÁŘ"), cols.name_w, style))
    t.append(" ")
    for sev in Severity:
        t.append(f"{sev.symbol:>2}", style=Style(color=p.severity(sev), bold=True))
        if sev is not Severity.LOW:
            t.append(" ")
    t.append("   ")
    t.append(pad("GIT", GIT_W, style))
    if cols.show_host:
        t.append(" ")
        t.append(pad("HOSTING", HOST_W, style))
        t.append(" ")
        t.append(pad(_("VIDITELNOST"), VIS_W, style))
    if cols.show_activity:
        t.append(" ")
        t.append(pad(_("AKTIVITA"), AGE_W, style))
        t.append(" ")
        t.append(f"{_('POSLEDNÍ MĚSÍC'):>{COMMITS_W}}", style=style)
    t.stylize(style, 0, 10)
    return t


def visibility_text(repo: RepoResult, p: Palette) -> Text:
    """Viditelnost repa na hostingu: veřejné, soukromé, neznámá (hosting ji nevrátil), — bez hostingu."""
    if repo.visibility == "public":
        return Text(_("veřejné"), style=Style(color=p.med))
    if repo.visibility == "private":
        return Text(_("soukromé"), style=Style(color=p.muted))
    if repo.forge:
        return Text(_("neznámá"), style=Style(color=p.dim))
    return Text("—", style=Style(color=p.dim))


def activity_text(repo: RepoResult, p: Palette, now: datetime, stale_days: int) -> Text:
    """Stáří posledního commitu a počet commitů za 30 dní (prázdné, když žádný).

    Barva podle stáří: aktivní (≤ 30 dní) normálně, starší tlumeně,
    nad limitem „bez tepu“ výstražně.
    """
    if repo.hosting_only:  # repo není lokálně, historii neznáme
        return pad("—", ACT_W, Style(color=p.dim))
    last = repo.state.last_commit
    if last is None:
        color = p.dim
    elif now - last > timedelta(days=stale_days):
        color = p.med
    elif now - last > timedelta(days=30):
        color = p.muted
    else:
        color = p.text
    t = pad(short_age(last, now), AGE_W, Style(color=color))
    n = sum(repo.state.pulse)
    t.append(" ")
    t.append(f"{n:>{COMMITS_W}}" if n else " " * COMMITS_W, style=Style(color=p.accent))
    return t


def security_incomplete(repo: RepoResult) -> bool:
    """Bezpečnostní kontrola neprošla celé repo a neprověřená část mohla skrývat nález."""
    return any(
        f.check_id == INCOMPLETE_ID
        and f.category is Category.SECURITY
        and f.severity.rank >= Severity.MEDIUM.rank
        for f in repo.findings
    )


def repo_row(
    repo: RepoResult,
    cols: Columns,
    p: Palette,
    forge_labels: Mapping[str, str] | None = None,
    *,
    now: datetime | None = None,
    stale_days: int = 90,
) -> Text:
    repo_band = band(repo)
    color = getattr(p, BAND_COLOR[repo_band])  # barva skóre = barva skupiny (#73)
    t = Text()
    t.append("▌", style=Style(color=color))
    t.append(f"{score_label(repo.score):>3} ", style=Style(color=color, bold=True))
    t.append(gauge(repo.score), style=Style(color=color))
    t.append("  ")
    name_style = Style(color=p.text, bold=repo_band is Band.HIGH)
    note = " " + _("neúplný sken")
    if security_incomplete(repo) and cols.name_w >= len(note) + 8:
        # bezpečnostní sken neprošel celý: „bez nálezů“ by mohlo klamat, proto text u názvu
        t.append(pad(repo.name, cols.name_w - len(note), name_style))
        t.append(note, style=Style(color=p.med))
    else:
        t.append(pad(repo.name, cols.name_w, name_style))
    t.append(" ")
    counts = repo.counts()
    for sev in Severity:
        n = counts[sev]
        t.append(f"{n:>2}", style=Style(color=p.severity(sev)) if n else Style(color=p.dim))
        if sev is not Severity.LOW:
            t.append(" ")
    t.append("   ")
    state = git_state(repo)
    state_style = (
        Style(color=p.muted)
        if state in (_("čisté"), _("archiv"))
        else Style(color=p.med if _("bez remote") not in state else p.high)
    )
    t.append(pad(state, GIT_W, state_style))
    if cols.show_host:
        t.append(" ")
        if repo.forge:
            label = (forge_labels or {}).get(repo.forge, repo.forge)
            t.append(pad(label, HOST_W, Style(color=p.text)))
        else:
            t.append(pad("—", HOST_W, Style(color=p.dim)))
        t.append(" ")
        t.append(pad(visibility_text(repo, p), VIS_W))
    if cols.show_activity:
        t.append(" ")
        t.append_text(activity_text(repo, p, now or datetime.now(UTC), stale_days))
        t.append(" ")
    return t


def group_header(group: Group, width: int, p: Palette, *, collapsed: bool, toggle_key: str) -> Text:
    color = getattr(p, BAND_COLOR[group.band]) if group.band else p.accent
    label = f"── {group.label} · {len(group.repos)}"
    if group.note:
        label += f" {group.note}"
    if collapsed:
        label += _(" sbaleno · {toggle_key} rozbalí").format(toggle_key=toggle_key)
    label += " "
    t = Text(label, style=Style(color=color, bold=True))
    t.append("─" * max(0, width - len(label) - 1), style=Style(color=p.border))
    return t


def preview_text(repo: RepoResult | None, width: int, p: Palette, limit: int = 4) -> Text:
    title = _("── NÁHLED · {name} ").format(name=repo.name) if repo else _("── NÁHLED ")
    t = Text(title, style=Style(color=p.accent, bold=True))
    t.append("─" * max(0, width - len(title)), style=Style(color=p.border))
    if repo is None:
        t.append(_("\n  vyber repo (j/k)"), style=Style(color=p.muted))
        return t
    findings = sorted(repo.findings, key=lambda f: (-f.severity.rank, f.check_id))
    if not findings:
        t.append(_("\n  ✓ bez nálezů"), style=Style(color=p.ok))
        return t
    id_w = min(24, max(len(f.check_id) for f in findings[:limit]) + 1)
    for f in findings[:limit]:
        line = Text("\n  ")
        line.append(f"{f.severity.symbol} ", style=Style(color=p.severity(f.severity)))
        line.append(pad(f.check_id, id_w, Style(color=p.text)))
        line.append(" ")
        msg = Text(f.message, style=Style(color=p.muted))
        if f.fixable:
            msg.append(_("   ✓ opravitelné"), style=Style(color=p.ok))
        line.append(pad(msg, max(4, width - id_w - 6)))
        t.append(line)
    if len(findings) > limit:
        t.append(
            "\n    " + more(len(findings) - limit),
            style=Style(color=p.muted),
        )
    return t
