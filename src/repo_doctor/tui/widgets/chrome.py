"""Společná kostra obrazovek (#214): horní lišta se záložkami a řádek s drobečky a postupem.

Obsah bere z obrazovky, na které je: `tab` (aktivní záložka), `crumbs()` (drobečky)
a `chrome_right()` (vpravo postup repa, na přehledu „Co teď“).
"""

from __future__ import annotations

from collections.abc import Sequence
from typing import TYPE_CHECKING

from rich.style import Style
from rich.text import Text
from textual.widgets import Static

from repo_doctor.czech import plural
from repo_doctor.i18n import N_, _
from repo_doctor.tui.progress import Step

if TYPE_CHECKING:
    from repo_doctor.tui.app import RepoDoctorApp

# (záložka, akce v keymap, název, krátký název) – pořadí podle návrhu, čísla se nemění
TABS: tuple[tuple[str, str, str, str], ...] = (
    ("dashboard", "screen_overview", N_("Přehled"), N_("Přehl.")),
    ("folders", "screen_folders", N_("Složky"), N_("Složky")),
    ("forges", "screen_forges", N_("Hostingy"), N_("Host.")),
    ("remote", "screen_remote", N_("Vzdálená"), N_("Vzdál.")),
    ("cleanup", "screen_cleanup", N_("Úklid"), N_("Úklid")),
    ("sync", "screen_sync", "Sync", "Sync"),
    ("export", "screen_export", "Export", "Exp."),
    ("settings", "screen_settings", N_("Nastavení"), N_("Nast.")),
    ("tools", "screen_tools", N_("Nástroje"), N_("Nástr.")),
)
BRAND = "repo-doctor"


def tab_label(tab: str) -> str:
    return next((_(name) for t, _a, name, _s in TABS if t == tab), tab)


def _tabs_text(app: RepoDoctorApp, active: str, width: int) -> Text:
    """Záložky, které se vejdou: plné názvy → zkrácené → jen čísla (aktivní s názvem)."""
    p = app.palette
    for mode in ("full", "short", "numbers"):
        t = Text()
        t.append(f"{BRAND}  ", style=Style(color=p.accent, bold=True))
        for tab, action, name, short in TABS:
            key = app.key(action)
            on = tab == active
            label = _(name) if mode == "full" or on else _(short) if mode == "short" else ""
            chunk = f" {key} {label} " if label else f" {key} "
            if on:
                t.append(chunk, style=Style(color=p.background, bgcolor=p.accent, bold=True))
                t.append(" ")
            else:
                t.append(f" {key}", style=Style(color=p.accent))
                if label:
                    t.append(f" {label} ", style=Style(color=p.muted))
                else:
                    t.append(" ")
        if t.cell_len <= width or mode == "numbers":
            return t
    raise AssertionError  # pragma: no cover


def _tabs_mode(tabs: Text, app: RepoDoctorApp) -> str:
    return "full" if _(TABS[-1][2]) in tabs.plain else "short"


def connection_text(app: RepoDoctorApp, *, short: bool = False) -> Text:
    """`● online · sken 10:46 · 2 hostingy`; `short` jen stav připojení."""
    p = app.palette
    t = Text()
    if app.offline:
        t.append("○ ", style=Style(color=p.muted))
        t.append(_("offline"), style=Style(color=p.muted))
    else:
        t.append("● ", style=Style(color=p.ok))
        t.append(_("online"), style=Style(color=p.ok))
    if short:
        return t
    when = app.result.finished_at
    if when is not None:
        t.append(
            _(" · sken {time:%H:%M}").format(time=when.astimezone()), style=Style(color=p.muted)
        )
    n = len(app.config.forges)
    t.append(
        f" · {n} {plural(n, _('hosting'), _('hostingy'), _('hostingů'))}",
        style=Style(color=p.muted),
    )
    return t


def crumbs_text(app: RepoDoctorApp, crumbs: Sequence[str]) -> Text:
    p = app.palette
    t = Text()
    for i, crumb in enumerate(crumbs):
        if i:
            t.append(" › ", style=Style(color=p.muted))
        last = i == len(crumbs) - 1
        t.append(crumb, style=Style(color=p.text if last else p.muted, bold=last))
    return t


def progress_text(app: RepoDoctorApp, steps: Sequence[Step], width: int) -> Text:
    """`✓ sken ── ● léčba ── ○ push …`; když se nevejde, jen značky `✓ ● ○ ○ ○ ○`."""
    p = app.palette
    colors = {
        "done": p.ok,
        "current": p.accent,
        "running": p.med,
        "failed": p.high,
        "todo": p.muted,
    }
    full = Text()
    for i, step in enumerate(steps):
        if i:
            full.append(" ── ", style=Style(color=p.border))
        style = Style(color=colors[step.state], bold=step.state == "current")
        full.append(f"{step.mark} {step.label}", style=style)
    if full.cell_len <= width:
        return full
    short = Text()
    for i, step in enumerate(steps):
        if i:
            short.append(" ")
        short.append(step.mark, style=Style(color=colors[step.state]))
    return short


class TopBar(Static):
    """Dva řádky nahoře: záložky se stavem připojení a drobečky s postupem repa."""

    DEFAULT_CSS = """
    TopBar { height: 2; dock: top; background: $background; padding: 0 1; }
    """

    def on_mount(self) -> None:
        self.refresh_bar()

    def on_resize(self) -> None:
        self.refresh_bar()

    def refresh_bar(self) -> None:
        if not self.is_mounted:
            return
        app: RepoDoctorApp = self.app  # type: ignore[assignment]
        screen = self.screen
        width = max(20, (self.size.width or app.size.width) - 2)
        active = getattr(screen, "tab", "")
        # záložky mají přednost: když se plné nevejdou, zkrátí se nejdřív stav připojení
        for right in (connection_text(app), connection_text(app, short=True)):
            tabs = _tabs_text(app, active, width - right.cell_len - 1)
            if tabs.cell_len + right.cell_len + 1 <= width and _tabs_mode(tabs, app) == "full":
                break
        line1 = _justify(tabs, right, width)
        crumbs_fn = getattr(screen, "crumbs", None)
        crumbs = crumbs_text(app, crumbs_fn() if callable(crumbs_fn) else [])
        extra_fn = getattr(screen, "chrome_right", None)
        room = width - crumbs.cell_len - 3
        extra = extra_fn(room) if callable(extra_fn) else None
        line2 = _justify(crumbs, extra, width) if extra is not None else crumbs
        out = Text()
        out.append_text(line1)
        out.append("\n")
        out.append_text(line2)
        self.update(out)


def _justify(left: Text, right: Text | None, width: int) -> Text:
    out = left.copy()
    if right is None or not right.cell_len:
        return out
    gap = width - left.cell_len - right.cell_len
    if gap < 1:
        out.truncate(max(0, width - right.cell_len - 1))
        gap = width - out.cell_len - right.cell_len
    out.append(" " * max(1, gap))
    out.append_text(right)
    return out


SECRET_CHECKS = frozenset({"secrets-tree", "secrets-history", "env-committed"})


def now_text(app: RepoDoctorApp, width: int) -> Text | None:
    """Řádek „Co teď“ na přehledu: co čeká na uživatele napříč repy."""
    p = app.palette
    items: list[tuple[str, str]] = []
    secrets = sum(
        1 for r in app.result.repos if any(f.check_id in SECRET_CHECKS for f in r.findings)
    )
    if secrets:
        items.append(
            (
                plural(
                    secrets,
                    _("{n} repo s tajemstvím"),
                    _("{n} repa s tajemstvím"),
                    _("{n} rep s tajemstvím"),
                ).format(n=secrets),
                p.high,
            )
        )
    live = len(app.workflows.live)
    if live:
        items.append(
            (
                plural(
                    live, _("{n} oprava běží"), _("{n} opravy běží"), _("{n} oprav běží")
                ).format(n=live),
                p.med,
            )
        )
    failed = sum(1 for e in app.workflows.inbox.entries if e.level == "error" and not e.read)
    if failed:
        items.append(
            (
                plural(
                    failed, _("{n} oprava selhala"), _("{n} opravy selhaly"), _("{n} oprav selhalo")
                ).format(n=failed),
                p.high,
            )
        )
    if not items:
        return None
    t = Text(_("Co teď: "), style=Style(color=p.accent, bold=True))
    for i, (text, color) in enumerate(items):
        if i:
            t.append(" · ", style=Style(color=p.muted))
        t.append(text, style=Style(color=color))
    if t.cell_len > width:
        t.truncate(max(0, width), overflow="ellipsis")
    return t
