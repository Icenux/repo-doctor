"""Shared screen frame (#214): top bar with tabs and a line with breadcrumbs and progress.

It takes the content from the screen it is on: `tab` (active tab), `crumbs()` (breadcrumbs)
and `chrome_right()` (on the right the repo progress, on the Dashboard "What now").
"""

from __future__ import annotations

from collections.abc import Sequence
from typing import TYPE_CHECKING

from rich.style import Style
from rich.text import Text
from textual.widgets import Static

from repo_doctor.tui.progress import Step
from repo_doctor.words import plural

if TYPE_CHECKING:
    from repo_doctor.tui.app import RepoDoctorApp

# (tab, action in keymap, name, short name) – order per the design, the numbers do not change
TABS: tuple[tuple[str, str, str, str], ...] = (
    ("dashboard", "screen_overview", "Dashboard", "Dash."),
    ("folders", "screen_folders", "Folders", "Folders"),
    ("forges", "screen_forges", "Hostings", "Host."),
    ("remote", "screen_remote", "Remote", "Remote"),
    ("cleanup", "screen_cleanup", "Cleanup", "Cleanup"),
    ("sync", "screen_sync", "Sync", "Sync"),
    ("export", "screen_export", "Export", "Exp."),
    ("settings", "screen_settings", "Settings", "Sett."),
    ("tools", "screen_tools", "Tools", "Tools"),
)


def tab_label(tab: str) -> str:
    return next((name for t, _a, name, _s in TABS if t == tab), tab)


def _tabs_text(app: RepoDoctorApp, active: str, width: int) -> Text:
    """Tabs that fit: full names → shortened → numbers only (the active one with its name).

    The application name is not in the bar (#285): the tabs get the space."""
    return _tabs_fit(app, active, width)[0]


def _tabs_fit(app: RepoDoctorApp, active: str, width: int) -> tuple[Text, bool]:
    """Like `_tabs_text`, plus whether these are the full names.

    The mode cannot be told from the text: e.g. "Tools" has the same full and short name."""
    p = app.palette
    modes = ("full", "short", "numbers")
    for mode in modes:
        t = Text()
        for tab, action, name, short in TABS:
            key = app.key(action)
            on = tab == active
            label = name if mode == "full" or on else short if mode == "short" else ""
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
        if t.cell_len <= width or mode == modes[-1]:
            return t, mode == modes[0]
    raise AssertionError  # pragma: no cover


def connection_text(app: RepoDoctorApp, *, short: bool = False) -> Text:
    """`● online · scan 10:46 · 2 hostings`; `short` only the connection state."""
    p = app.palette
    t = Text()
    if app.offline:
        t.append("○ ", style=Style(color=p.muted))
        t.append("offline", style=Style(color=p.muted))
    else:
        t.append("● ", style=Style(color=p.ok))
        t.append("online", style=Style(color=p.ok))
    if short:
        return t
    when = app.result.finished_at
    if when is not None:
        t.append(f" · scan {when.astimezone():%H:%M}", style=Style(color=p.muted))
    n = len(app.config.forges)
    t.append(
        f" · {n} {plural(n, 'hosting', 'hostings')}",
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
    """`✓ scan ── ● treatment ── ○ push …`; when it does not fit, with shorter separators, and only
    then just the marks `✓ ● ○ ○ ○ ○` – labels take priority as long as they fit (#230)."""
    p = app.palette
    colors = {
        "done": p.ok,
        "current": p.accent,
        "running": p.med,
        "failed": p.high,
        "todo": p.muted,
    }
    for sep in (" ── ", " ─ ", " "):
        full = Text()
        for i, step in enumerate(steps):
            if i:
                full.append(sep, style=Style(color=p.border))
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
    """Two lines at the top: tabs with the connection state and breadcrumbs with the repo progress."""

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
        # before layout `size` is zero: the bar content is narrower than the window by the padding (0 1),
        # otherwise the connection state would be somewhere else than after layout (#285)
        width = max(20, (self.size.width or app.size.width - 2) - 2)
        active = getattr(screen, "tab", "")
        # tabs take priority: when the full ones do not fit, the connection state is shortened first
        for right in (connection_text(app), connection_text(app, short=True)):
            tabs, full = _tabs_fit(app, active, width - right.cell_len - 1)
            if full:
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


def now_text(app: RepoDoctorApp, width: int) -> Text | None:
    """The "What now" line on the Dashboard: what waits for the user across repos (#214, #215)."""
    from repo_doctor.tui.next_step import now_counts, now_label, waiting

    p = app.palette
    repos = app.result.repos
    pending = waiting(repos, app.workflows.live, app.fix_branches, app.publish_cache)
    colors = {"secrets": p.high, "failed": p.high, "live": p.accent}
    items = [
        (now_label(kind, n), colors.get(kind, p.med)) for kind, n in now_counts(repos, pending)
    ]
    if not items:
        return None
    t = Text("What now: ", style=Style(color=p.accent, bold=True))
    for i, (text, color) in enumerate(items):
        if i:
            t.append(" · ", style=Style(color=p.muted))
        t.append(text, style=Style(color=color))
    if t.cell_len > width:
        t.truncate(max(0, width), overflow="ellipsis")
    return t
