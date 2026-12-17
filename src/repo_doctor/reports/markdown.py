"""Markdown report – pro uložení nebo vložení do issue."""

from __future__ import annotations

import re
from collections.abc import Callable
from datetime import datetime
from html import escape

from repo_doctor.czech import places
from repo_doctor.grouping import FindingGroup, group
from repo_doctor.grouping import ordered as by_severity
from repo_doctor.i18n import _
from repo_doctor.models import RepoResult, ScanResult, Severity
from repo_doctor.reports import (
    confidence_legend,
    confidence_note,
    group_confidence_note,
    local_time,
    place_note,
    visibility_label,
)
from repo_doctor.scoring import band, gauge, score_label, sort_score


def fix_legend(code: Callable[[str], str], text: Callable[[str], str] = str) -> str:
    """Vysvětlivka značky ✓ v patičce reportu; `code` obalí příkaz, `text` ošetří zbytek."""
    legend = _(
        "✓ = opravitelné automaticky: {cli} v příkazové řádce nebo obrazovka Léčba v TUI ({tui})."
    )
    return text(legend).format(cli=code("repo-doctor fix"), tui=code("repo-doctor"))


def _code(text: str) -> str:
    """Kódový span, který zachová i zpětné apostrofy v textu (a escapuje `|` pro tabulky)."""
    text = text.replace("|", "\\|").replace("\n", " ")
    fence = "`" * (max((len(m) for m in re.findall(r"`+", text)), default=0) + 1)
    pad = " " if text.startswith("`") or text.endswith("`") else ""
    return f"{fence}{pad}{text}{pad}{fence}"


def _cell(text: str) -> str:
    return text.replace("|", "\\|").replace("\n", " ").replace("`", "'")


def _html(text: str) -> str:
    """Text do HTML uvnitř buňky tabulky (rozbalovací seznam míst)."""
    return escape(text.replace("\n", " ")).replace("|", "&#124;")


def _group_row(g: FindingGroup) -> str:
    """Skupina stejných nálezů (#255): jeden řádek s počtem a rozbalovacím seznamem míst."""
    sev = g.severity
    fix = " ✓" if g.all_fixable else ""
    n = places(g.count)
    items = []
    for f in g.findings:
        where = f.location.render()
        text = _html(f"{f.message} · {where}" if where else f.message)
        if f.snippet:
            text += f" <code>{_html(f.snippet)}</code>"
        items.append(text + _html(place_note(f, g)))
    summary = f"<details><summary>{n}</summary>{'<br>'.join(items)}</details>"
    return (
        f"| {sev.symbol} {sev.short}{group_confidence_note(g)} | `{g.check_id}`{fix} | "
        f"{_cell(_(g.title))} · {n} | {summary} |"
    )


def _counts(repo: RepoResult) -> str:
    c = repo.counts()
    return " ".join(f"{s.symbol}{c[s]}" for s in Severity)


def render(result: ScanResult, *, no_pulse_days: int = 90, now: datetime | None = None) -> str:
    s = result.summary(no_pulse_days, now)
    when = local_time(result.finished_at or result.started_at)
    lines = [
        "# repo-doctor – report",
        "",
        _("Sken {when}{offline}{cancelled}.").format(
            when=when,
            offline=_(" (offline)") if result.offline else "",
            cancelled=_(" – **přerušený**") if result.cancelled else "",
        ),
        "",
        _("| repozitáře | ▲ HIGH | ◆ MED | ● LOW | zdraví |"),
        "|---:|---:|---:|---:|---:|",
        f"| {s.repos} | {s.by_severity[Severity.HIGH]} | {s.by_severity[Severity.MEDIUM]} | "
        f"{s.by_severity[Severity.LOW]} | {s.health}/100 |",
        "",
    ]
    if result.warnings:
        lines += [_("> **Upozornění**"), ">"]
        lines += [f"> - {_cell(w)}" for w in result.warnings]
        lines.append("")
    lines += [
        _("## Přehled"),
        "",
        _("| skóre | repozitář | pásmo | nálezy | hosting |"),
        "|---:|---|---|---|---|",
    ]
    ordered = sorted(result.repos, key=lambda r: (sort_score(r.score), r.name))
    for r in ordered:
        vis = visibility_label(r.visibility)
        host = f"{r.forge or '—'} {vis}".strip()
        lines.append(
            f"| {score_label(r.score)} {gauge(r.score)} | `{_cell(r.name)}` | {band(r).label} | "
            f"{_counts(r)} | {_cell(host)} |"
        )
    lines.append("")
    clean = [r for r in ordered if not r.findings and not r.errors]
    for r in ordered:
        if r in clean:
            continue
        lines += [f"## {_cell(r.name)} – {score_label(r.score)}/100", "", f"`{_cell(r.path)}`", ""]
        if r.hosting_only:
            lines += [
                _("_Jen na hostingu {forge} – sken běžel nad kopií v mezipaměti._").format(
                    forge=_cell(r.forge or "")
                ),
                "",
            ]
        if not r.findings:
            lines += [_("Bez nálezů. ✓"), ""]
        else:
            lines += [_("| severity | kontrola | nález | kde |"), "|---|---|---|---|"]
            for item in group(by_severity(r.findings)):
                if isinstance(item, FindingGroup):
                    lines.append(_group_row(item))
                    continue
                f = item
                where = f.location.render()
                if f.snippet:
                    where = f"{where} · {_code(f.snippet)}" if where else _code(f.snippet)
                fix = " ✓" if f.fixable else ""
                lines.append(
                    f"| {f.severity.symbol} {f.severity.short}{confidence_note(f)} | `{f.check_id}`{fix} | {_cell(f.message)} | {_cell(where)} |"
                )
            lines.append("")
        if r.skipped:
            lines.append(
                _("Přeskočeno: ")
                + ", ".join(f"`{k}` ({_cell(v)})" for k, v in sorted(r.skipped.items()))
            )
            lines.append("")
        if r.errors:
            lines.append(
                _("Chyby: ") + ", ".join(f"`{k}`: {_cell(v)}" for k, v in sorted(r.errors.items()))
            )
            lines.append("")
        if r.allowlisted:
            lines += [_("Skryto allowlistem: {n}").format(n=r.allowlisted), ""]
        if r.hidden_fakes:
            lines += [_("Skryto jako zjevně vymyšlené hodnoty: {n}").format(n=r.hidden_fakes), ""]
    if clean:
        lines += [_("## Bez nálezů ✓"), "", ", ".join(f"`{_cell(r.name)}`" for r in clean), ""]
    lines += ["---", fix_legend(lambda cmd: f"`{cmd}`"), "", confidence_legend(), ""]
    return "\n".join(lines)
