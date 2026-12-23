"""The "vital signs" header: counts, health, activity and scan progress."""

from __future__ import annotations

import random
from collections.abc import Mapping
from datetime import datetime

from rich.style import Style
from rich.text import Text
from textual.widgets import Static

from repo_doctor.models import ScanResult, Severity
from repo_doctor.notify import RunState
from repo_doctor.scoring import gauge
from repo_doctor.tui.theme import Palette
from repo_doctor.words import plural

# Braille dots: [column][row] -> bit; one cell thus has 2×4 sub-cells for "dots".
_BRAILLE = ((0x01, 0x02, 0x04, 0x40), (0x08, 0x10, 0x20, 0x80))
_TICKS_PER_CELL = 2


def scan_dots(width: int, frame: int) -> list[int]:
    """Braille dot masks for each cell of the bar; the dots fly from right to left, each on its own track.

    The tracks (row, speed, offset) are fixed by the bar width, so the position is a pure function
    of the frame – one column can thus have several of them, another none.
    """
    rng = random.Random(width)  # noqa: S311 – vzhled animace, ne kryptografie
    span = width * _TICKS_PER_CELL
    cells = [0] * width
    for _lane in range(max(3, width * 2 // 3)):
        row = rng.randrange(4)
        speed = rng.randint(1, 3)
        x = (rng.randrange(span) - speed * frame) % span
        cells[x // _TICKS_PER_CELL] |= _BRAILLE[x % _TICKS_PER_CELL][row]
    return cells


def scan_bar(width: int, done: int, total: int, frame: int, p: Palette) -> Text:
    """Scan progress indicator: the filled part is solid green, the dots fly only in the right part.

    The animation must not bleed into the green bar that moves from left to right (#89).
    """
    filled = round(width * done / total) if total else 0
    t = Text()
    for i, mask in enumerate(scan_dots(width, frame)):
        if i < filled:
            t.append(" ", style=Style(bgcolor=p.ok))
            continue
        char = chr(0x2800 + mask) if mask else " "
        t.append(char, style=Style(color=p.muted, bgcolor=p.dim))
    return t


def line_width(t: Text) -> int:
    """Width of the last line of text (in terminal cells)."""
    return Text(t.plain.rsplit("\n", 1)[-1]).cell_len


def hosting_issue_text(
    result: ScanResult,
    p: Palette,
    room: int,
    forge_labels: Mapping[str, str] | None = None,
) -> Text:
    """A specific hosting problem from the last scan, not just the hosting name.

    Shows the first problem in full (shortened to fit the line) and the count of the others; all of them are
    in the detail on the Hostings screen and in the notice after the scan.
    """
    labels = forge_labels or {}
    issues = [
        (labels.get(forge, forge), issue)
        for forge, items in sorted(result.hosting_issues.items())
        for issue in items
    ]
    label, issue = issues[0]
    rest = len(issues) - 1
    tail = " (+{n} {word})".format(n=rest, word=plural(rest, "more", "more")) if rest else ""
    head = f" · ⚠ {label}: "
    body = Text(issue)
    body.truncate(max(8, room - len(head) - len(tail)), overflow="ellipsis")
    t = Text(head, style=Style(color=p.high, bold=True))
    t.append_text(body.copy())
    t.stylize(Style(color=p.high), len(head))
    t.append(tail, style=Style(color=p.high))
    return t


def activity_summary(result: ScanResult, p: Palette, room: int, *, wide: bool) -> Text:
    """`active 8/23`: repos with a commit in the last 30 days.

    The "no pulse" count is not here (#285): the term was not clear and the age of the last commit
    is shown in the ACTIVITY column (above `limits.no_pulse_days` in a warning colour)."""
    active = sum(1 for r in result.repos if sum(r.state.pulse))
    t = Text("    " if wide else "  ")
    t.append("active ", style=Style(color=p.muted))
    t.append(f"{active}/{len(result.repos)}", style=Style(color=p.text, bold=True))
    return t if t.cell_len <= room else Text()


def vitals_text(
    result: ScanResult,
    p: Palette,
    width: int,
    *,
    no_pulse_days: int,
    scanning: bool,
    done: int,
    total: int,
    current: str,
    keys: tuple[str, str] = ("R", "x"),
    forge_labels: Mapping[str, str] | None = None,
    scheduled: RunState | None = None,
    frame: int = 0,
) -> Text:
    s = result.summary(no_pulse_days)
    t = Text()
    t.append(f"{s.repos} repositories", style=Style(color=p.text, bold=True))
    wide = width >= 96
    gap = "    " if wide else "  "
    t.append(gap)
    for sev in Severity:
        n = s.by_severity[sev]
        style = Style(color=p.severity(sev), bold=True) if n else Style(color=p.dim)
        t.append(f"{sev.symbol} {sev.short} {n}", style=style)
        t.append("   " if wide else "  ")
    t.append("  " if wide else "")
    t.append("health ", style=Style(color=p.muted))
    blocks = 10 if width >= 90 else 5
    t.append(gauge(s.health, blocks), style=Style(color=p.score(s.health)))
    t.append(f" {s.health}", style=Style(color=p.score(s.health), bold=True))
    t.append_text(activity_summary(result, p, width - t.cell_len, wide=wide))
    t.append("\n")
    if scanning:
        bar_w = 20 if width >= 90 else 10
        t.append("scan ", style=Style(color=p.muted))
        t.append_text(scan_bar(bar_w, done, total, frame, p))
        t.append(f" {done}/{total}", style=Style(color=p.text))
        if current:
            t.append("   › ", style=Style(color=p.muted))
            t.append(current, style=Style(color=p.text))
        t.append(f"   {keys[1]} cancels the scan", style=Style(color=p.dim))
    else:
        when = result.finished_at
        if when is not None:
            local = when.astimezone()
            dur = (when - result.started_at).total_seconds()
            t.append(
                f"last scan {local:%b %-d %H:%M}",
                style=Style(color=p.muted),
            )
            t.append(f" · {dur:.0f} s", style=Style(color=p.dim))
        else:
            t.append("no scan yet", style=Style(color=p.muted))
        if result.cancelled:
            t.append(" · interrupted", style=Style(color=p.med))
        if result.hosting_issues:
            t.append_text(hosting_issue_text(result, p, width - line_width(t), forge_labels))
        elif result.warnings:
            t.append(
                f" · ⚠ {len(result.warnings)} {plural(len(result.warnings), 'warning', 'warnings')}",
                style=Style(color=p.med),
            )
        if scheduled is not None:
            try:
                at = datetime.fromisoformat(scheduled.ts).astimezone()
                label = at.strftime("%b %-d %H:%M")
            except ValueError:
                label = "?"
            t.append(f" · scheduled {label}", style=Style(color=p.muted))
            t.append(
                " ⚠ changes" if scheduled.changes else " no changes",
                style=Style(color=p.med if scheduled.changes else p.dim),
            )
    t.truncate(width * 2, overflow="ellipsis")
    lines = t.split("\n")
    for line in lines:
        line.truncate(width, overflow="ellipsis")
    return Text("\n").join(lines)


class Vitals(Static):
    DEFAULT_CSS = """
    Vitals { height: 4; border: round $accent; padding: 0 1; border-title-color: $accent; }
    """
