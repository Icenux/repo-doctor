"""Karta repa: nálezy podle toho, co s nimi (nebo podle kategorií), a diagnóza vybraného nálezu."""

from __future__ import annotations

import contextlib
import subprocess
from datetime import datetime
from pathlib import Path
from typing import TYPE_CHECKING

from rich.style import Style
from rich.text import Text
from textual import on, work
from textual.app import ComposeResult
from textual.containers import Horizontal, Vertical, VerticalScroll
from textual.events import Resize
from textual.widgets import Static, Tree

from repo_doctor import history
from repo_doctor.allowstats import kind_label
from repo_doctor.checkdocs import left_steps
from repo_doctor.checkdocs import load as load_doc
from repo_doctor.checks.secrets import merge_duplicates
from repo_doctor.cleanup import human
from repo_doctor.config import ALLOW_KINDS, AllowEntry, AllowKind, ConfigError
from repo_doctor.czech import commits, files, more, places, plural
from repo_doctor.grouping import FindingGroup, group
from repo_doctor.i18n import N_, _
from repo_doctor.liveness import DATA_KEY, SECRET_CHECKS, Verdict
from repo_doctor.models import Category, Confidence, Finding, RepoResult, Severity
from repo_doctor.scoring import (
    HIGH_BAND_TOP,
    MINOR_MAX,
    PENALTY,
    PER_CHECK_CAP,
    breakdown,
    deductions,
    gauge,
    guessed_high,
    score,
    score_label,
)
from repo_doctor.tui.bindings import bindings
from repo_doctor.tui.next_step import fixes_text
from repo_doctor.tui.screens.base import BaseScreen, RepoChromeMixin, notify_from_thread
from repo_doctor.tui.screens.dialogs import AllowReasonDialog, InputDialog
from repo_doctor.tui.suspend import suspended
from repo_doctor.tui.util import (
    editor_command,
    git_state,
    home_path,
    is_gui_editor,
    open_in_editor_detached,
    open_url,
    relative_time,
    wl_copy,
)
from repo_doctor.tui.widgets.chrome import TopBar
from repo_doctor.tui.widgets.keybar import KeyBar
from repo_doctor.tui.widgets.panel import split_title

if TYPE_CHECKING:
    from repo_doctor.tui.app import RepoDoctorApp, StatusMessage
    from repo_doctor.tui.theme import Palette

CATEGORY_ORDER = (Category.SECURITY, Category.FORGE, Category.MAINTENANCE, Category.GIT)
# Seskupení podle toho, co s nálezem (#216): (klíč, značka, název, akce s klávesou, popis akce)
ACTION_GROUPS = (
    ("fix", "✓", N_("OPRAVÍ LÉČBA"), "open_fix", ""),
    ("manual", "✎", N_("RUČNĚ"), "open_editor", N_("otevře soubor")),
    ("forge", "⚙", N_("NASTAVENÍ HOSTINGU"), "open_web", N_("otevře web")),
    ("review", "·", N_("K POSOUZENÍ"), "allowlist", N_("skryje")),
)
HIDDEN_KEY = "hidden"  # skupina nálezů skrytých allowlistem (#301), vždy poslední a sbalená
DETAIL_MIN_HEIGHT = 40  # od této výšky terminálu jsou pod hlavičkou i řádky KÓD, HISTORIE…


def action_group(f: Finding) -> str:
    """Co s nálezem: opraví léčba, ručně, nastavení na hostingu, nebo jen posoudit (LOW)."""
    if f.fixable:
        return "fix"
    if f.category is Category.FORGE:
        return "forge"
    if f.severity is Severity.LOW:
        return "review"
    return "manual"


def short_desc(f: Finding) -> str:
    """Krátký popis do seznamu: druh a místo („GitHub token · deploy.sh:2“), jinak zpráva."""
    where = f.location.render()
    if f.kind and where:
        return f"{f.kind} · {where}"
    return f.message


def place_desc(f: Finding) -> str:
    """Místo ve skupině stejných nálezů (#255): kde a zpráva („ci.yml:18 · akce … “)."""
    where = f.location.render()
    return f"{where} · {f.message}" if where else f.message


def label_width(*extra: str) -> int:
    """Šířka sloupce popisků diagnózy: nejdelší popisek + mezera, i po překladu („confidence“)."""
    labels = (
        _("nález"),
        _("skupina"),
        _("jistota"),
        _("kde"),
        _("typ"),
        _("ukázka"),
        _("token"),
        _("oprava"),
        _("skryto"),
        *extra,
    )
    return max(8, *(len(label) + 1 for label in labels))


GROUP_PLACES = 12  # kolik míst skupiny vypíše diagnóza, zbytek je v rozbaleném seznamu


def group_diagnosis(g: FindingGroup, app: RepoDoctorApp) -> Text:
    """Diagnóza skupiny stejných nálezů (#255): počet, místa a postup jednou pro všechny."""
    p = app.palette
    muted = Style(color=p.muted)
    head = Style(color=p.accent, bold=True)
    t = Text()
    t.append(
        f"{g.severity.symbol} {g.severity.short}",
        style=Style(color=p.severity(g.severity), bold=True),
    )
    t.append(f"  {_(g.title)}\n\n", style=Style(color=p.text, bold=True))

    width = label_width()

    def row(label: str, value: str | Text) -> None:
        t.append(f"{label:<{width}}", style=muted)
        t.append(value if isinstance(value, Text) else Text(value, style=Style(color=p.text)))
        t.append("\n")

    row(_("skupina"), _("{places} · stejná kontrola i pravidlo").format(places=places(g.count)))
    if g.confidence is not None:
        row(_("jistota"), confidence_text(g.first, p))
    if g.kind:
        row(_("typ"), g.kind)
    fixable = sum(1 for f in g.findings if f.fixable)
    if fixable:
        fix = Text(
            _("✓ léčba") if fixable == g.count else _("✓ léčba u {n}").format(n=places(fixable)),
            style=Style(color=p.ok, bold=True),
        )
        fix.append(f" · {app.key('open_fix')}", style=muted)
        row(_("oprava"), fix)
    else:
        row(_("oprava"), Text(_("ručně – postup níže"), style=Style(color=p.med)))
    t.append(_("\nMÍSTA\n"), style=head)
    for f in g.findings[:GROUP_PLACES]:
        mark = f.severity.symbol + ("?" if f.band_severity is not f.severity else "")
        t.append(f"{mark} ", style=Style(color=p.severity(f.severity)))
        t.append(place_desc(f) + "\n", style=Style(color=p.text))
    if g.count > GROUP_PLACES:
        t.append(more(g.count - GROUP_PLACES) + "\n", style=muted)
    doc = load_doc(g.check_id)
    if doc and doc.why:
        t.append(_("\nPROČ TO VADÍ\n"), style=head)
        t.append(doc.why + "\n", style=Style(color=p.text))
    steps = (left_steps(doc, list(g.findings)) if fixable else doc.steps) if doc else []
    if steps:
        t.append(_("\nCO ZBÝVÁ NA TOBĚ\n"), style=Style(color=p.med, bold=True))
        for i, step in enumerate(steps, start=1):
            t.append(f"{i}  ", style=Style(color=p.med, bold=True))
            t.append(step.replace("`", "") + "\n", style=Style(color=p.text))
    t.append(
        _("\nEnter rozbalí místa – otevřít soubor nebo skrýt (allowlist) jde jednotlivé místo."),
        style=muted,
    )
    return t


def card_header(repo: RepoResult, app: RepoDoctorApp, width: int) -> Text:
    """Dva řádky (#216): skóre s rozpadem a tím, jak se srážky skládají (#230); větev, remote
    a viditelnost, CI, ochrana větve, alerty, PR, jazyky a poslední commit. Na vysokém
    terminálu i řádky KÓD, HISTORIE…"""
    p = app.palette
    muted = Style(color=p.muted)
    text = Style(color=p.text)
    gap = "   "
    t = Text()
    t.append(_("SKÓRE "), style=muted)
    color = p.score(repo.score)
    t.append(f"{score_label(repo.score)}/100 ", style=Style(color=color, bold=True))
    t.append(gauge(repo.score), style=Style(color=color))
    if repo.untrusted_owner:
        t.append(_("    nelze zkontrolovat"), style=Style(color=p.med, bold=True))
        t.append(
            _("\ngit repo odmítl – patří jinému uživateli (safe.directory). Postup je v nálezu."),
            style=text,
        )
        return t
    if repo.stale_copy is not None:
        t.append(_("    nelze zkontrolovat"), style=Style(color=p.med, bold=True))
        t.append(
            _(
                "\n{reason}. Starý commit se nekontroluje – výsledek by neodpovídal stavu na "
                "hostingu. Sken repa ({key}) to zkusí znovu."
            ).format(reason=repo.stale_copy, key=app.key("scan_repo")),
            style=text,
        )
        return t
    parts = [(sev, "", n, lost) for sev, (n, lost) in breakdown(repo.findings).items() if n]
    guesses, guess_lost = guessed_high(repo.findings)
    if guesses:  # HIGH odhady (#252) hned za jistými HIGH
        at = 1 if parts and parts[0][0] is Severity.HIGH else 0
        parts.insert(at, (Severity.HIGH, "?", guesses, guess_lost))
    if parts:
        t.append(_("  proč: "), style=muted)
        for i, (sev, mark, n, lost) in enumerate(parts):
            if i:
                t.append("  ")
            t.append(f"{n} {sev.symbol}{mark}", style=Style(color=p.severity(sev)))
            t.append(f" −{lost}", style=muted)
        # pravidla skládání: co se nevejde na řádek skóre, pokračuje na dalším (užší terminál)
        dim = Style(color=p.dim)
        line_w = t.cell_len
        for sep, part in _score_rule(repo, p):
            if line_w + len(sep) + part.cell_len > max(30, width - 4):
                t.append("\n" + " " * SCORE_INDENT)
                line_w = SCORE_INDENT
            else:
                t.append(sep, style=dim)
                line_w += len(sep)
            t.append_text(part)
            line_w += part.cell_len
    # první řádek patří skóre a jeho rozpadu (#230), větev a remote začínají druhý
    t.append("\n")
    t.append(_("větev "), style=muted)
    t.append(repo.state.branch or ("detached" if repo.state.detached else "—"), style=text)
    t.append(f" · {git_state(repo)}", style=muted)
    t.append(gap + "remote ", style=muted)
    remote = repo.remotes[0] if repo.remotes else None
    if remote:
        label = f"{remote.forge or remote.host or ''}:{remote.owner_path or ''}".strip(":")
        t.append(label or remote.url, style=text)
        t.append(" · ", style=muted)
        if repo.visibility == "public":
            t.append(_("◉ veřejné"), style=Style(color=p.high, bold=True))
        elif repo.visibility == "private":
            t.append(_("○ privátní"), style=muted)
        else:
            t.append(_("viditelnost neznámá"), style=Style(color=p.dim))
    else:
        t.append(_("žádný (bez zálohy)"), style=Style(color=p.high))
    t.append(gap)
    info = repo.forge_info
    if "ci" in info:
        ci = info.get("ci")
        if ci == "failure":
            t.append(
                _("CI ✗ selhalo #{v}").format(v=info.get("ci_number") or "?"),
                style=Style(color=p.high),
            )
        elif ci == "success":
            t.append(_("CI ✓ prošlo"), style=Style(color=p.ok))
        else:
            t.append(f"CI {ci or '—'}", style=muted)
        prot = info.get("protected")
        t.append(gap + _("ochrana větve "), style=muted)
        t.append(
            _("✓ zapnutá") if prot else _("✗ chybí") if prot is False else "?",
            style=Style(color=p.ok if prot else p.high if prot is False else p.dim),
        )
        alerts = info.get("alerts")
        t.append(gap + _("alerty "), style=muted)
        t.append(
            str(alerts) if alerts is not None else "?",
            style=Style(color=p.high if alerts else p.text),
        )
        t.append(gap + _("otevřené PR "), style=muted)
        t.append(str(info.get("open_items", 0)), style=text)
    elif repo.skipped.get("forge-ci-failing"):
        t.append(f"hosting: {repo.skipped['forge-ci-failing']}", style=Style(color=p.dim))
    else:
        t.append(_("hosting: bez dat"), style=Style(color=p.dim))
    code = _code_items(repo, p)
    if code:
        t.append(gap)
        for i, item in enumerate(code):
            if i:
                t.append(" · ", style=Style(color=p.dim))
            t.append_text(item)
    t.append(gap)
    t.append(
        _("poslední commit {relative_time}").format(
            relative_time=relative_time(repo.state.last_commit, app.now())
        ),
        style=muted,
    )
    lines = t.split("\n")
    for line in lines:
        line.truncate(max(30, width - 4), overflow="ellipsis")
    t = Text("\n").join(lines)
    if repo.hosting_only:
        t.append(
            _(
                "\nRepo je jen na hostingu – kontroly běžely nad kopií v mezipaměti. Léčba a push "
                "potřebují lokální klon (Vzdálená repa, {key})."
            ).format(key=app.key("screen_remote")),
            style=muted,
        )
    if "fetch" in repo.errors:
        t.append(_("\nfetch ✗ "), style=Style(color=p.high))
        t.append(repo.errors["fetch"], style=text)
        if "fetch_detail" in repo.errors:
            t.append(
                _("  (git: {v})").format(v=repo.errors["fetch_detail"]), style=Style(color=p.dim)
            )
    if app.size.height >= DETAIL_MIN_HEIGHT:  # vysoký terminál: zbude místo i na podrobnosti
        for label, items in detail_items(repo, app):
            for line in layout_items(label, items, max(30, width - 4), wrap=True, p=p):
                t.append("\n")
                t.append_text(line)
    return t


def _score_rule(repo: RepoResult, p: Palette) -> list[tuple[str, Text]]:
    """Jak se srážky skládají do skóre (#230), stejně jako `scoring.score`: jedna kontrola
    sráží nejvýš strop, MED a LOW (i HIGH odhady, #252) se sčítají se zpomalením (nejvýš
    MINOR_MAX) a s jistým či pravděpodobným HIGH nálezem je skóre v pásmu 1–39. Jinak tedy
    platí 100 − srážka.

    Vrací části s oddělovačem před nimi – hlavička je podle šířky skládá na řádky."""
    d = deductions(repo.findings)
    muted = Style(color=p.muted)
    parts: list[tuple[str, Text]] = []
    # závažnosti, kde zabral strop na jednu kontrolu (proto srážka není počet × body)
    capped = [
        sev for sev, (n, lost) in breakdown(repo.findings).items() if n and lost < n * PENALTY[sev]
    ]
    guesses, guess_lost = guessed_high(repo.findings)
    if guess_lost < guesses * PENALTY[Severity.HIGH] and Severity.HIGH not in capped:
        capped.insert(0, Severity.HIGH)
    if capped:
        caps = " ".join(f"{sev.symbol}−{PER_CHECK_CAP[sev]}" for sev in capped)
        parts.append(
            (" · ", Text(_("jedna kontrola nejvýš {caps}").format(caps=caps), style=muted))
        )
    if d.minor_raw and d.minor != d.minor_raw:
        parts.append(
            (
                " → ",
                Text(
                    (
                        _("◆●▲? dohromady −{minor} (nejvýš −{cap})")
                        if d.guessed
                        else _("◆● dohromady −{minor} (nejvýš −{cap})")
                    ).format(minor=d.minor, cap=MINOR_MAX),
                    style=muted,
                ),
            )
        )
    if d.guessed:
        parts.append(
            (
                " · ",
                Text(
                    _("▲? odhad – do 1–{top} nesráží").format(top=HIGH_BAND_TOP),
                    style=muted,
                ),
            )
        )
    if d.high:
        parts.append((" · ", Text(_("s ▲ skóre 1–{top}").format(top=HIGH_BAND_TOP), style=muted)))
    return parts


def _code_items(repo: RepoResult, p: Palette) -> list[Text]:
    """Jazyky (nad 5 %), počet souborů a velikost do druhého řádku hlavičky."""
    d = repo.details
    out: list[Text] = []
    total = sum(lang.bytes for lang in d.languages)
    for lang in d.languages[:3]:
        share = lang.bytes * 100 / total if total else 0
        if share >= 5:
            out.append(
                Text.assemble(
                    (lang.name, Style(color=p.text)), (f" {share:.0f} %", Style(color=p.muted))
                )
            )
    if d.files is not None:
        out.append(Text(files(d.files), style=Style(color=p.muted)))
    if d.worktree_bytes is not None:
        out.append(Text(human(d.worktree_bytes), style=Style(color=p.muted)))
    return out


def _date(when: datetime) -> str:
    return when.astimezone().strftime(_("%-d. %-m. %Y"))


SCORE_INDENT = 6  # pokračování řádku skóre pod jeho hodnotou
LABEL_W = 13  # nejdelší popisek (DEPENDENCIES) + mezera


def layout_items(
    label: str, items: list[Text], width: int, *, wrap: bool, p: Palette
) -> list[Text]:
    """Popisek a položky oddělené „ · “; zalomí se mezi položkami, jinak se uřízne."""
    sep = Text(" · ", style=Style(color=p.dim))
    lines = [Text(label.ljust(LABEL_W), style=Style(color=p.muted))]
    for item in items:
        line = lines[-1]
        first = line.cell_len <= LABEL_W
        if wrap and not first and line.cell_len + sep.cell_len + item.cell_len > width:
            line = Text(" " * LABEL_W)
            lines.append(line)
            first = True
        if not first:
            line.append_text(sep)
        line.append_text(item)
    for line in lines:
        line.truncate(width, overflow="ellipsis")
    return lines


def detail_items(repo: RepoResult, app: RepoDoctorApp) -> list[tuple[str, list[Text]]]:
    """Řádky KÓD / ZÁVISLOSTI / HISTORIE / NA HOSTINGU z `repo.details` (#36); prázdné vynechá."""
    p = app.palette
    d = repo.details
    label, text = Style(color=p.muted), Style(color=p.text)

    def item(*parts: tuple[str, Style]) -> Text:
        return Text.assemble(*parts)

    result: list[tuple[str, list[Text]]] = []
    code: list[Text] = []
    total = sum(lang.bytes for lang in d.languages)
    for lang in d.languages:
        share = lang.bytes * 100 / total if total else 0
        code.append(item((lang.name, text), (f" {share:.0f} %" if share >= 1 else " <1 %", label)))
    if d.files is not None:
        code.append(item((files(d.files), label)))
    if d.worktree_bytes is not None:
        code.append(item((human(d.worktree_bytes), label)))
    if d.git_bytes is not None:
        code.append(item((f".git {human(d.git_bytes)}", label)))
    if d.license:
        code.append(item((_("licence "), label), (d.license, text)))
    if code:
        result.append((_("KÓD"), code))

    deps = []
    for eco in d.ecosystems:
        managers = f" ({', '.join(eco.managers)})" if eco.managers else ""
        counts = (
            _(" {direct} přímých / {total} celkem").format(direct=eco.direct, total=eco.total)
            if eco.total or eco.direct
            else ""
        )
        deps.append(item((f"{eco.name}{managers}", text), (counts, label)))
    if deps:
        result.append((_("ZÁVISLOSTI"), deps))

    hist: list[Text] = []
    if d.first_commit is not None:
        hist.append(item((_("od "), label), (_date(d.first_commit), text)))
    if n := repo.state.commit_count:
        hist.append(item((commits(n), text)))
    if d.commits_30d is not None:
        hist.append(item((_("{commits_30d} za 30 dní").format(commits_30d=d.commits_30d), label)))
    if d.commits_year is not None:
        hist.append(item((_("{commits_year} za rok").format(commits_year=d.commits_year), label)))
    if d.authors:
        top = ", ".join(f"{a.name} {a.commits}" for a in d.top_authors)
        hist.append(
            item(
                (_("autoři {authors}").format(authors=d.authors), text),
                (f" ({top})" if top else "", label),
            )
        )
    if d.branches is not None:
        hist.append(item((_("větve {branches}").format(branches=d.branches), text)))
    if d.last_tag:
        when = f" ({_date(d.last_tag_date)})" if d.last_tag_date else ""
        hist.append(item((f"tag {d.last_tag}", text), (when, label)))
    if hist:
        result.append((_("HISTORIE"), hist))

    forge: list[Text] = []
    if d.forge_description:
        forge.append(item((d.forge_description, text)))
    if d.forge_topics:
        forge.append(item((_("témata "), label), (", ".join(d.forge_topics), text)))
    if d.forge_stars is not None:
        forge.append(item((f"★ {d.forge_stars}", text)))
    if d.forge_forks is not None:
        forge.append(item((_("forky {forge_forks}").format(forge_forks=d.forge_forks), text)))
    if d.forge_open_issues is not None:
        forge.append(item((f"issues {d.forge_open_issues}", text)))
    if d.forge_created is not None:
        forge.append(item((_("vytvořeno {date}").format(date=_date(d.forge_created)), label)))
    if d.forge_pushed is not None:
        forge.append(item((f"push {relative_time(d.forge_pushed, app.now())}", label)))
    if forge:
        result.append((_("NA HOSTINGU"), forge))
    return result


def diagnosis(
    finding: Finding | None, app: RepoDoctorApp, *, hidden_reason: str | None = None
) -> Text:
    """Diagnóza (#216): nález, místo a oprava; proč to vadí, co udělá léčba, co zbývá na tobě
    a akce k vybranému nálezu. `hidden_reason` = nález je skrytý allowlistem (#301)."""
    p = app.palette
    muted = Style(color=p.muted)
    head = Style(color=p.accent, bold=True)
    if finding is None:
        return Text(_("Vyber nález vlevo (j/k)."), style=muted)
    t = Text()
    t.append(
        f"{finding.severity.symbol} {finding.severity.short}",
        style=Style(color=p.severity(finding.severity), bold=True),
    )
    # název kontroly je msgid – přeloží i nálezy z uloženého skenu v jiném jazyce
    t.append(f"  {_(finding.title)}\n\n", style=Style(color=p.text, bold=True))

    # názvy polí z `data` bývají delší (fixed_in, package) – sloupec podle nejdelšího + mezera
    shown_keys = [k for k in finding.data if k not in ("count", "rule", DATA_KEY)]
    width = label_width(*shown_keys)

    def row(label: str, value: str | Text) -> None:
        t.append(f"{label:<{width}}", style=muted)
        t.append(value if isinstance(value, Text) else Text(value, style=Style(color=p.text)))
        t.append("\n")

    doc = load_doc(finding.check_id)
    if hidden_reason is not None:
        row(
            _("skryto"),
            Text(
                _("{reason} · do skóre se nepočítá").format(reason=hidden_reason),
                style=Style(color=p.muted),
            ),
        )
    row(_("nález"), finding.message)
    row(_("jistota"), confidence_text(finding, p))
    where = finding.location.render()
    if where:
        row(_("kde"), where)
    if finding.kind:
        row(_("typ"), finding.kind)
    if finding.snippet:
        sn = Text(finding.snippet, style=Style(color=p.med))
        sn.append(_("   odmaskovat nejde · o otevře soubor"), style=Style(color=p.dim))
        row(_("ukázka"), sn)
    if (verdict := finding.data.get(DATA_KEY)) in tuple(Verdict):  # ověření tokenu (#258)
        v = Verdict(str(verdict))
        color = {Verdict.LIVE: p.high, Verdict.DEAD: p.ok, Verdict.UNKNOWN: p.muted}[v]
        row(_("token"), Text(v.label, style=Style(color=color, bold=True)))
    for key, value in finding.data.items():
        if key in ("count", "rule", DATA_KEY):
            continue
        shown = ", ".join(map(str, value[:8])) if isinstance(value, list) else str(value)
        row(key, shown)
    treatment = doc.treatment if doc and finding.fixable else []
    if finding.fixable:
        fix = Text(_("✓ léčba"), style=Style(color=p.ok, bold=True))
        fix.append(f" · {app.key('open_fix')}", style=Style(color=p.muted))
        row(_("oprava"), fix)
    else:
        row(_("oprava"), Text(_("ručně – postup níže"), style=Style(color=p.med)))
    if doc and doc.why:
        t.append(_("\nPROČ TO VADÍ\n"), style=head)
        t.append(doc.why + "\n", style=Style(color=p.text))
    n = 0
    if treatment:
        t.append(_("\nCO UDĚLÁ LÉČBA\n"), style=Style(color=p.ok, bold=True))
        for step in treatment:
            n += 1
            t.append(f"{n}  ", style=Style(color=p.ok))
            t.append(step.replace("`", "") + "\n", style=Style(color=p.text))
    left = (left_steps(doc, [finding]) if finding.fixable else doc.steps) if doc else []
    if left or finding.fixable:
        t.append(_("\nCO ZBÝVÁ NA TOBĚ\n"), style=Style(color=p.med, bold=True))
    for step in left:
        n += 1
        t.append(f"{n}  ", style=Style(color=p.med, bold=True))
        t.append(step.replace("`", "") + "\n", style=Style(color=p.text))
    if finding.fixable and not left:
        t.append(
            _(
                "Nic dalšího – zkontroluj opravnou větev a pošli ji ({key} odeslání oprav).\n"
            ).format(key=app.key("publish_open")),
            style=Style(color=p.text),
        )
    if doc and doc.note:
        t.append("\n" + doc.note + "\n", style=Style(color=p.med))
    t.append("\n")
    t.append_text(finding_actions(finding, app, hidden=hidden_reason is not None))
    return t


def id_cell(check_id: str, width: int) -> str:
    """Id kontroly ve sloupci `width` (včetně mezery): delší se zkrátí výpustkou, od zprávy
    ho vždy dělí mezera (#285). Celé id je v titulku diagnózy."""
    if len(check_id) < width:
        return f"{check_id:<{width}}"
    return check_id[: max(1, width - 2)] + "… "


def confidence_text(finding: Finding, p: Palette) -> Text:
    """Jistota nálezu (#252); u HIGH odhadu i to, že repo do pásma HIGH nesráží."""
    c = finding.confidence
    color = {Confidence.CERTAIN: p.text, Confidence.LIKELY: p.med, Confidence.GUESS: p.muted}[c]
    t = Text(c.label, style=Style(color=color))
    if finding.severity is Severity.HIGH and not finding.sets_band:
        t.append(
            _(" · strhne body, repo do pásma HIGH (1–{top}) nedá").format(top=HIGH_BAND_TOP),
            style=Style(color=p.dim),
        )
    return t


def finding_actions(finding: Finding, app: RepoDoctorApp, *, hidden: bool = False) -> Text:
    """Akce k vybranému nálezu přímo pod diagnózou (#216); u skrytého nálezu vrácení (#301)."""
    p = app.palette
    actions: list[tuple[str, str]] = []
    if hidden:
        actions.append(("allowlist", _("vrátit mezi nálezy")))
    elif finding.fixable:
        actions.append(("open_fix", _("opravit léčbou")))
    if finding.location.path:
        name = finding.location.path.rsplit("/", 1)[-1]
        actions.append(("open_editor", _("otevřít {file}").format(file=name)))
    elif finding.category is Category.FORGE:
        actions.append(("open_web", _("otevřít na webu")))
    if not hidden:
        actions.append(("allowlist", _("skrýt (allowlist)")))
    if finding.check_id in SECRET_CHECKS and not hidden:
        actions.append(("verify_token", _("ověřit, jestli platí")))
    if finding.location.path:
        actions.append(("copy_path", _("kopírovat cestu")))
    t = Text()
    for i, (action, label) in enumerate(actions):
        if i:
            t.append("   ")
        t.append(
            f" {app.key(action)} ", style=Style(color=p.background, bgcolor=p.accent, bold=True)
        )
        t.append(f" {label}", style=Style(color=p.text))
    return t


class DetailScreen(RepoChromeMixin, BaseScreen):
    help_context = "detail"
    BINDINGS = [*BaseScreen.BINDINGS, *bindings("detail")]

    def __init__(self, path: str) -> None:
        super().__init__()
        self.path = path
        self.current: Finding | None = None
        self.current_group: FindingGroup | None = None  # vybraný řádek se stejnými nálezy (#255)
        self.by_action = True  # #216: nálezy podle toho, co s nimi; alt+g přepne na kategorie

    @property
    def rd(self) -> RepoDoctorApp:
        return self.app  # type: ignore[return-value]

    @property
    def repo(self) -> RepoResult | None:
        return self.rd.repo(self.path)

    def compose(self) -> ComposeResult:
        yield TopBar()
        yield Static(id="card-header")
        with Horizontal(id="card-body"):
            with Vertical(id="findings-panel"):
                tree: Tree[Finding | FindingGroup | str | None] = Tree(_("nálezy"), id="findings")
                tree.show_root = False
                tree.guide_depth = 2
                yield tree
                yield Static(id="findings-hint")
            with VerticalScroll(id="diagnosis"):
                yield Static(id="diag")
        yield KeyBar(self._keys())

    def on_mount(self) -> None:
        self.render_all()
        self.load_progress()
        self.query_one(Tree).focus()

    def on_resize(self, event: Resize) -> None:
        self.render_all()

    def on_theme_changed(self) -> None:
        self.render_all()

    def on_results_changed(self, paths: set[str] | None) -> None:
        """Nový sken repa: karta (hlavička, skupiny, patička) se překreslí z nových nálezů."""
        if paths is None or self.path in paths:
            self.render_all()

    def render_all(self) -> None:
        repo = self.repo
        app = self.rd
        p = app.palette
        header = self.query_one("#card-header", Static)
        if repo is None:
            header.update(Text(_("Repo už není ve výsledcích skenu."), style=Style(color=p.muted)))
            return
        split_title(header, _("karta · {name}").format(name=repo.name), home_path(repo.path))
        header.update(card_header(repo, app, self.app.size.width))
        tree = self.query_one(Tree)
        keep = self.current.fingerprint(repo.name) if self.current else None
        keep_group = self.current_group.key if self.current_group else None
        collapsed = {n.data for n in tree.root.children if not n.is_expanded and n.children}
        expanded = {n.data for n in tree.root.children if n.is_expanded}
        opened = {  # rozbalené skupiny stejných nálezů (#255) zůstanou rozbalené
            c.data.key
            for n in tree.root.children
            for c in n.children
            if isinstance(c.data, FindingGroup) and c.is_expanded
        }
        tree.clear()
        panel = self.query_one("#findings-panel")
        how = _("podle toho, co s nimi") if self.by_action else _("podle kategorií")
        panel.border_title = _(" NÁLEZY · {len} · {how} ").format(len=len(repo.findings), how=how)
        first = None
        kept = None
        inner = max(24, (panel.size.width or self.app.size.width * 2 // 5) - 8)
        id_w = min(24, max((len(f.check_id) for f in repo.findings), default=8) + 1)
        # HIGH odhad má v seznamu ▲? jako v řádku skóre (#252); sloupec se rozšíří jen tehdy
        mark_w = (
            2 if any(f.severity is Severity.HIGH and not f.sets_band for f in repo.findings) else 1
        )
        desc_w = inner - id_w - mark_w + 1 - (2 if self.by_action else 4)  # „ ✓“

        def leaf_text(
            f: Finding | FindingGroup, head: str, desc: str, width: int, *, dim: bool = False
        ) -> Text:
            mark = f.severity.symbol + ("?" if f.band_severity is not f.severity else "")
            leaf = Text(f"{mark:<{mark_w}} ", style=Style(color=p.severity(f.severity)))
            leaf.append(head, style=Style(color=p.text))
            if width >= 8:
                text = Text(desc, style=Style(color=p.muted))
                text.truncate(width, overflow="ellipsis")
                leaf.append_text(text)
            fixable = f.all_fixable if isinstance(f, FindingGroup) else f.fixable
            if not self.by_action and fixable and not dim:
                leaf.append(" ✓", style=Style(color=p.ok))
            if dim:  # skrytý nález (#301): celý šedě
                leaf.stylize(Style(color=p.dim))
            return leaf

        for key, mark, title, items, hint in self._groups(repo):
            label = Text(f"{mark} {_(title)} · {len(items)}", style=Style(color=p.text, bold=True))
            if hint:
                label.append(f"   {hint}", style=Style(color=p.muted))
            if key == HIDDEN_KEY:
                # skryté nálezy (#301): sbalené, dokud je uživatel nerozbalí
                label.stylize(Style(color=p.muted))
                node = tree.root.add(label, data=key, expand=key in expanded)
                for f in items:
                    n = node.add_leaf(
                        leaf_text(f, id_cell(f.check_id, id_w), short_desc(f), desc_w, dim=True),
                        data=f,
                    )
                    # právě skrytý nález skupinu nerozbalí; kurzor jde na další nález
                    if node.is_expanded and keep is not None and f.fingerprint(repo.name) == keep:
                        kept = n
                if not items:  # uložený sken ze starší verze skryté nálezy nemá
                    node.add_leaf(
                        Text(
                            _("zobrazí se po skenu repa ({key})").format(key=app.key("scan_repo")),
                            style=Style(color=p.muted),
                        )
                    )
                continue
            node = tree.root.add(label, data=key, expand=bool(items) and key not in collapsed)
            for item in group(items):
                if isinstance(item, FindingGroup):
                    # stejné nálezy (#255): jeden řádek s počtem, místa se rozbalí pod ním
                    g = item
                    count = f"{places(g.count)} · {_(g.title)}"  # počet první, název se zkrátí
                    # značka rozbalení (2 znaky) posune řádek; popis začne pod popisy nálezů
                    head_w = max(len(g.check_id) + 1, id_w - 2)
                    gnode = node.add(
                        leaf_text(g, f"{g.check_id:<{head_w}}", count, desc_w - head_w + id_w - 2),
                        data=g,
                        expand=g.key in opened,
                    )
                    if first is None:
                        first = gnode
                    if keep_group is not None and g.key == keep_group:
                        kept = gnode
                    for f in g.findings:
                        n = gnode.add_leaf(
                            leaf_text(f, "", place_desc(f), desc_w + id_w - 2), data=f
                        )
                        if keep is not None and f.fingerprint(repo.name) == keep:
                            kept = n
                    continue
                f = item
                n = node.add_leaf(
                    leaf_text(f, id_cell(f.check_id, id_w), short_desc(f), desc_w), data=f
                )
                if first is None:
                    first = n
                if keep is not None and f.fingerprint(repo.name) == keep:
                    kept = n
        hint_text = Text(
            _("{key} seskupit jinak\n").format(key=app.key("group_cycle")),
            style=Style(color=p.muted),
        )
        hint_text.append(
            _("{key} skryje / vrátí nález").format(key=app.key("allowlist")),
            style=Style(color=p.muted),
        )
        self.query_one("#findings-hint", Static).update(hint_text)
        target = kept or first
        if target is not None:
            parent = target.parent
            while parent is not None:  # i skupina stejných nálezů, ve které je vybrané místo
                parent.expand()
                parent = parent.parent
            if kept is not None:
                # Řádky stromu se přepočítají až po překreslení – dřív by kurzor skočil na první řádek (#135)
                tree.call_after_refresh(tree.move_cursor, target)
            else:
                tree.move_cursor(target)
            self._select(target.data)
        else:
            self._select(None)
        self._show()

    def _hidden_reason(self) -> str | None:
        entry = self._hidden_entry(self.current)
        return entry.reason if entry is not None else None

    def _select(self, data: object) -> None:
        """Vybraný nález, nebo skupina stejných nálezů (#255) – pak `current` není žádný."""
        self.current = data if isinstance(data, Finding) else None
        self.current_group = data if isinstance(data, FindingGroup) else None

    def _groups(self, repo: RepoResult) -> list[tuple[str, str, str, list[Finding], str]]:
        """Skupiny stromu: (klíč, značka, název, nálezy, nápověda s klávesou)."""
        app = self.rd

        def order(items: list[Finding]) -> list[Finding]:
            return sorted(items, key=lambda f: (-f.severity.rank, f.check_id))

        out: list[tuple[str, str, str, list[Finding], str]]
        if not self.by_action:
            out = [
                (
                    cat.value,
                    "",
                    cat.label,
                    order([f for f in repo.findings if f.category is cat]),
                    "",
                )
                for cat in CATEGORY_ORDER
            ]
        else:
            out = []
            for key, mark, title, action, desc in ACTION_GROUPS:
                items = order([f for f in repo.findings if action_group(f) == key])
                if not items:
                    continue
                hint = app.key(action) + (f" {_(desc)}" if desc else "")
                out.append((key, mark, title, items, hint))
        if repo.hidden or repo.allowlisted:
            # skryté allowlistem (#301): vždy poslední, `a` nález vrátí
            hint = _("{key} vrátí").format(key=app.key("allowlist"))
            out.append((HIDDEN_KEY, "⊘", N_("SKRYTÉ (ALLOWLIST)"), order(repo.hidden), hint))
        return out

    def _hidden_entry(self, finding: Finding | None) -> AllowEntry | None:
        """Záznam allowlistu, který vybraný nález skrývá (#301); None = nález není skrytý."""
        repo = self.repo
        if repo is None or finding is None:
            return None
        fp = finding.fingerprint(repo.name)
        if not any(h.fingerprint(repo.name) == fp for h in repo.hidden):
            return None
        entry = next((a for a in self.rd.config.allowlist if a.hash == fp), None)
        return entry or AllowEntry(hash=fp, reason="?")

    def _keys(self) -> list[str | tuple[str, str]]:
        """Patička (#216): počet oprav u léčby a soubor právě vybraného nálezu."""
        repo = self.repo
        n = sum(1 for f in repo.findings if f.fixable) if repo else 0
        hosting_only = repo is not None and repo.hosting_only
        keys: list[str | tuple[str, str]] = [
            # repo jen na hostingu: léčba a odeslání potřebují klon, další krok je klon (#285)
            ("screen_remote", _("naklonovat (vzdálená repa)"))
            if hosting_only
            else ("open_fix", _("léčba ({fixes})").format(fixes=fixes_text(n)) if n else _("léčba"))
        ]
        path = self.current.location.path if self.current else None
        if path:
            keys.append(("open_editor", _("otevřít {file}").format(file=path.rsplit("/", 1)[-1])))
        keys += [
            (
                "allowlist",
                _("vrátit nález") if self._hidden_entry(self.current) else _("skrýt nález"),
            ),
            *([] if hosting_only else [("publish_open", _("odeslání oprav"))]),
            ("group_cycle", _("seskupit jinak")),
            ("scan_repo", _("sken repa")),
            "open_web",
            "copy_path",
        ]
        return keys

    def status_default(self) -> StatusMessage | None:
        """Bez novější hlášky: co jde s vybraným nálezem a kolik tajemství zbývá ručně."""
        from repo_doctor.tui.app import StatusMessage
        from repo_doctor.tui.next_step import is_secret

        repo, f = self.repo, self.current
        if repo is None or f is None:
            return None
        parts = [
            _("Vybraný nález jde opravit léčbou.")
            if f.fixable
            else _("Vybraný nález se opravuje ručně – postup je vpravo.")
        ]
        secrets = sum(1 for x in repo.findings if is_secret(x.check_id) and not x.fixable)
        if secrets:
            parts.append(
                plural(
                    secrets,
                    _("1 tajemství je potřeba vyměnit ručně."),
                    _("{n} tajemství je potřeba vyměnit ručně."),
                    _("{n} tajemství je potřeba vyměnit ručně."),
                ).format(n=secrets)
            )
        return StatusMessage(" ".join(parts), "information")

    def action_group_cycle(self) -> None:
        self.by_action = not self.by_action
        self.render_all()

    def _show(self) -> None:
        g = self.current_group
        shown = self.current or (g.first if g else None)
        self.query_one("#diag", Static).update(
            group_diagnosis(g, self.rd)
            if g
            else diagnosis(self.current, self.rd, hidden_reason=self._hidden_reason())
        )
        self.query_one("#diagnosis").border_title = (
            _(" DIAGNÓZA · {id} ").format(id=shown.check_id) if shown else _(" DIAGNÓZA ")
        )
        if self.is_mounted:
            with contextlib.suppress(Exception):
                self.query_one(KeyBar).set_items(self._keys())
            self.rd.refresh_chrome()

    @on(Tree.NodeHighlighted)
    def _node(self, event: Tree.NodeHighlighted[Finding | FindingGroup | None]) -> None:
        # uzly skupin nesou klíč skupiny (str), nález listy, stejné nálezy FindingGroup (#255)
        if isinstance(event.node.data, Finding | FindingGroup):
            self._select(event.node.data)
            self._show()

    # ------------------------------------------------------------------ akce
    def action_open_fix(self) -> None:
        repo = self.repo
        if repo is None:
            return
        if not any(f.fixable for f in repo.findings):
            self.notify(_("Repo nemá žádné automaticky opravitelné nálezy."), severity="warning")
            return
        f, g = self.current, self.current_group  # i skupina stejných nálezů (#255)
        check = f.check_id if f and f.fixable else g.check_id if g and g.fixable else None
        self.rd.open_fix(repo.path, check)

    def action_publish_open(self) -> None:
        self.rd.open_publish(self.path)

    def action_allowlist(self) -> None:
        repo, finding = self.repo, self.current
        if repo is None or finding is None:
            self.notify(_("Vyber nález."), severity="warning")
            return
        fp = finding.fingerprint(repo.name)
        if self._hidden_entry(finding) is not None:
            self._unhide(repo, finding, fp)
            return

        def save(reason: str | None, kind: AllowKind | None = None) -> None:
            if not reason:
                return
            try:
                config = self.rd.store.add_allow(
                    AllowEntry(
                        hash=fp, reason=reason, check=finding.check_id, repo=repo.name, kind=kind
                    )
                )
            except ConfigError as err:
                self.notify(str(err), severity="error")
                return
            repo.hidden += [f for f in repo.findings if f.fingerprint(repo.name) == fp]
            repo.findings = [f for f in repo.findings if f.fingerprint(repo.name) != fp]
            repo.allowlisted += 1
            if repo.score is not None:
                repo.score = score(repo.findings)
            # MCP server (jiný proces) čte poslední sken z disku, ať vidí i tuhle výjimku
            if not self.rd.roots_override:  # jednorázové složky: poslední sken se nemění
                with contextlib.suppress(OSError):
                    history.save_last_scan(self.rd.result)
            self.rd.config_changed(config)
            self.notify(_("{check_id} přidán do allowlistu.").format(check_id=finding.check_id))
            self.render_all()

        def chosen(choice: str | None) -> None:
            if choice in ALLOW_KINDS:  # druh důvodu jednou klávesou (#257)
                save(kind_label(choice), choice)
            elif choice == "custom":
                self.app.push_screen(
                    InputDialog(
                        _("Allowlist"),
                        _("Proč skrýt nález {check_id}? (uloží se do config.toml)").format(
                            check_id=finding.check_id
                        ),
                        placeholder=_("např. testovací fixtura, falešný poplach"),
                    ),
                    save,
                )

        self.app.push_screen(AllowReasonDialog(finding.check_id), chosen)

    def _unhide(self, repo: RepoResult, finding: Finding, fp: str) -> None:
        """Vrátí skrytý nález mezi nálezy (#301): odebere záznam z allowlistu."""
        try:
            config = self.rd.store.remove_allow(fp)
        except ConfigError as err:
            self.notify(str(err), severity="error")
            return
        back = [f for f in repo.hidden if f.fingerprint(repo.name) == fp]
        repo.hidden = [f for f in repo.hidden if f.fingerprint(repo.name) != fp]
        repo.findings = merge_duplicates([*repo.findings, *back])
        repo.allowlisted = max(0, repo.allowlisted - len(back))
        if repo.score is not None:
            repo.score = score(repo.findings)
        if not self.rd.roots_override:
            with contextlib.suppress(OSError):
                history.save_last_scan(self.rd.result)
        self.rd.config_changed(config)
        self.notify(
            _("{check_id} vrácen mezi nálezy (odebrán z allowlistu).").format(
                check_id=finding.check_id
            )
        )
        self.render_all()

    def action_ignore_repo(self) -> None:
        repo = self.repo
        if repo is not None:
            self.rd.toggle_ignored(repo)

    def action_verify_token(self) -> None:
        from repo_doctor.tui.screens import liveness  # jen na výslovnou akci (#258)

        liveness.start(self.rd, self.repo, self.current)

    def action_open_editor(self) -> None:
        repo, finding = self.repo, self.current
        if repo is None:
            return
        if self.rd.refuse_hosting_only(repo.path):
            return
        rel = finding.location.path if finding else None
        target = Path(repo.path) / rel if rel else Path(repo.path)
        if rel and not target.exists():
            self.notify(
                _("Soubor {rel} v pracovním stromu neexistuje (je jen v historii).").format(
                    rel=rel
                ),
                severity="warning",
            )
            return
        cmd = editor_command(
            self.rd.config.ui.editor, target, finding.location.line if finding else None
        )
        try:
            if is_gui_editor(cmd):
                open_in_editor_detached(cmd)
                self.notify(_("Otevírám v {v}: {v2}").format(v=cmd[0], v2=rel or repo.name))
            else:
                with suspended(self.app):
                    subprocess.run(cmd, check=False)
        except FileNotFoundError:
            self.notify(
                _(
                    "Editor {v!r} není nainstalovaný – vyber jiný v Nastavení (klávesa {key})."
                ).format(v=cmd[0], key=self.rd.key("screen_settings")),
                severity="error",
            )
        except (OSError, Exception) as err:
            self.notify(_("Editor nejde spustit: {err}").format(err=err), severity="error")

    def action_open_web(self) -> None:
        repo = self.repo
        if repo is None or not repo.web_url:
            self.notify(_("Repo nemá webovou adresu hostingu."), severity="warning")
            return
        if not open_url(repo.web_url):
            self.notify(
                _("xdg-open není k dispozici: {web_url}").format(web_url=repo.web_url),
                severity="warning",
            )

    def action_export_sbom(self) -> None:
        repo = self.repo
        if repo is None:
            return
        if repo.untrusted_owner:
            self.notify(_("Repo patří jinému uživateli – SBOM nejde vytvořit."), severity="warning")
            return
        default = f"~/sbom/{repo.name}.cdx.json"

        def chosen(value: str | None) -> None:
            if value:
                self.do_export_sbom(Path(repo.path), value)

        self.app.push_screen(
            InputDialog(
                _("Export SBOM"),
                _("CycloneDX 1.5 (JSON) z lockfilů repa – bez sítě. Kam uložit?"),
                value=default,
                confirm_label=_("Exportovat"),
            ),
            chosen,
        )

    @work(thread=True, exclusive=True, group="sbom")
    def do_export_sbom(self, repo_path: Path, target: str) -> None:
        from repo_doctor.paths import expand_path
        from repo_doctor.sbom import write_sbom

        out = expand_path(target)
        try:
            write_sbom(repo_path, out)
        except FileExistsError:
            notify_from_thread(
                self,
                _("{out} už existuje – nepřepisuji.").format(out=out),
                severity="error",
                timeout=8,
            )
            return
        except (OSError, ValueError) as err:
            notify_from_thread(
                self,
                _("SBOM nejde uložit: {err}").format(err=err),
                severity="error",
                timeout=8,
            )
            return
        notify_from_thread(self, _("SBOM uložen: {out}").format(out=out))

    def action_copy_path(self) -> None:
        repo = self.repo
        if repo is None:
            return
        if not wl_copy(repo.path):
            self.app.copy_to_clipboard(repo.path)  # OSC 52
        self.notify(_("Zkopírováno: {path}").format(path=repo.path))
