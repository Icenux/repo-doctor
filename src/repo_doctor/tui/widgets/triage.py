"""Triage rows: stripe, score meter, severity counts, git state, hosting, visibility, activity
and next step."""

from __future__ import annotations

from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta

from rich.style import Style
from rich.text import Text

from repo_doctor.checks.base import INCOMPLETE_ID
from repo_doctor.models import Category, RepoResult, Severity
from repo_doctor.scoring import Band, band, gauge, score_label
from repo_doctor.tui.next_step import Step, fix_summary, is_secret, manual_text, secrets_text
from repo_doctor.tui.theme import Palette
from repo_doctor.tui.triage_model import Group
from repo_doctor.tui.util import git_state, pad, short_age
from repo_doctor.words import more, plural

BAND_COLOR = {
    Band.HIGH: "high",
    Band.MEDIUM: "med",
    Band.LOW: "low",
    Band.NONE: "ok",
    Band.UNCHECKED: "muted",
}

AGE_W = 11  # "3 wk ago", "no commits"
COMMITS_W = 14  # "LAST MONTH": number of commits in 30 days, right-aligned
ACT_W = AGE_W + 1 + COMMITS_W
GIT_W = 14
HOST_W = 12  # "Forgejo", "no remote"
VIS_MIN = 8  # "private"; the column is at least as wide as its heading
COUNTS_W = 8  # "12 12 12"
NAME_PREF = 22  # repo name when there is room; "Next step" gets the rest
NEXT_MIN = 20  # "f treatment · 4 fixes" fits whole
NEXT_MAX = 48
NAME_MIN = 13  # the longest names in the wireframe ("thesis-2019", "infra-notes") fit whole


def vis_w() -> int:
    """Width of the VISIBILITY column: the heading fits whole."""
    return max(VIS_MIN, Text("VISIBILITY").cell_len)


@dataclass(frozen=True)
class Columns:
    width: int
    show_activity: bool
    show_host: bool
    show_next: bool = True
    # visibility is its own column (#285); the default is with hosting so old calls keep working
    show_visibility: bool | None = None

    @property
    def visibility(self) -> bool:
        return self.show_host if self.show_visibility is None else self.show_visibility

    @property
    def _avail(self) -> int:
        """Room for the repo name and the next step (with a space between them)."""
        fixed = 1 + 1 + 3 + 1 + 5 + 2 + 1 + COUNTS_W + 3 + GIT_W
        if self.show_host:
            fixed += 1 + HOST_W
        if self.visibility:
            fixed += 1 + vis_w()
        if self.show_activity:
            fixed += 1 + ACT_W
        return self.width - fixed

    @property
    def name_w(self) -> int:
        avail = self._avail
        if not self.show_next:
            return max(8, avail)
        wide = max(NAME_PREF, avail - 1 - NEXT_MAX)
        # the name takes priority: it gets at least NAME_MIN, the next step the rest (shortened)
        return max(min(NAME_MIN, avail - 9), min(wide, avail - 1 - NEXT_MIN), 8)

    @property
    def next_w(self) -> int:
        return max(0, self._avail - 1 - self.name_w) if self.show_next else 0


def header_text(cols: Columns, p: Palette) -> Text:
    style = Style(color=p.muted, bold=True)
    t = Text(" ", style=style)  # above the stripe "▌"; SCORE starts above the number
    t.append(pad("SCORE", 9))
    t.append("  ")
    t.append(pad("REPOSITORY", cols.name_w, style))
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
    if cols.visibility:
        t.append(" ")
        t.append(pad("VISIBILITY", vis_w(), style))
    if cols.show_activity:
        t.append(" ")
        t.append(pad("ACTIVITY", AGE_W, style))
        t.append(" ")
        t.append(f"{'LAST MONTH':>{COMMITS_W}}", style=style)
    if cols.show_next:
        t.append(" ")
        t.append(pad("NEXT STEP", cols.next_w, style))
    t.stylize(style, 0, 10)
    return t


def step_text(step: Step, p: Palette, key_of: Callable[[str], str], width: int) -> Text:
    """`f treatment · 4 fixes`: key highlighted, text in the urgency colour."""
    colors = {"high": p.high, "med": p.med, "ok": p.ok, "accent": p.text, "muted": p.muted}
    t = Text()
    key = key_of(step.action) + " " if step.action else ""
    if key:
        t.append(key, style=Style(color=p.accent, bold=True))
    text = step.text
    if len(key) + len(text) > width:
        # narrow column (#220): key and first word instead of a cut-off text
        text = text.split()[0].rstrip(",.;:") if text.split() else text
    t.append(text, style=Style(color=colors[step.level]))
    return pad(t, width)


def host_text(repo: RepoResult, p: Palette, forge_labels: Mapping[str, str] | None) -> Text:
    """`GitHub`; without hosting "no remote" or "—". Visibility has its own column (#285)."""
    if not repo.forge:
        return Text("no remote" if not repo.remotes else "—", style=Style(color=p.dim))
    return Text((forge_labels or {}).get(repo.forge, repo.forge), style=Style(color=p.text))


def visibility_text(repo: RepoResult, p: Palette) -> Text:
    """Repo visibility on the hosting: public, private, unknown (the hosting did not return it), — without hosting.

    Without hosting it is always "—": the `visibility` value means nothing there (#285)."""
    if not repo.forge:
        return Text("—", style=Style(color=p.dim))
    if repo.visibility == "public":
        return Text("public", style=Style(color=p.med))
    if repo.visibility == "private":
        return Text("private", style=Style(color=p.muted))
    return Text("unknown", style=Style(color=p.dim))


def activity_text(repo: RepoResult, p: Palette, now: datetime, stale_days: int) -> Text:
    """Age of the last commit and number of commits in 30 days (empty when none).

    Colour by age: active (≤ 30 days) normal, older muted,
    no commit for longer than `stale_days` (`limits.no_pulse_days`) as a warning.
    """
    if repo.hosting_only:  # the repo is not local, the history is unknown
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


def only_guessed_high(repo: RepoResult) -> bool:
    """The repo has HIGH findings, but only with "guess" confidence: it gets "?" in the ▲ column (#285).

    The group and the filter are determined by `band_severity` – such a repo is in MED (#252) and without the mark
    it would not be clear why a repo with a HIGH finding is there."""
    highs = [f for f in repo.findings if f.severity is Severity.HIGH]
    return bool(highs) and not any(f.sets_band for f in highs)


def security_incomplete(repo: RepoResult) -> bool:
    """A security check did not cover the whole repo and the unchecked part could hide a finding."""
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
    step: Text | None = None,
    ignored: bool = False,
) -> Text:
    """Repo row; an ignored repo (#299) is fully grey (not the green dim, which reads as a colour)."""
    row = _repo_row(repo, cols, p, forge_labels, now=now, stale_days=stale_days, step=step)
    if ignored:
        row.stylize(Style(color=p.ignored, bold=False))
    return row


def _repo_row(
    repo: RepoResult,
    cols: Columns,
    p: Palette,
    forge_labels: Mapping[str, str] | None,
    *,
    now: datetime | None,
    stale_days: int,
    step: Text | None,
) -> Text:
    repo_band = band(repo)
    color = getattr(p, BAND_COLOR[repo_band])  # barva skóre = barva skupiny (#73)
    t = Text()
    t.append("▌", style=Style(color=color))
    t.append(f"{score_label(repo.score):>3} ", style=Style(color=color, bold=True))
    t.append(gauge(repo.score), style=Style(color=color))
    t.append("  ")
    name_style = Style(color=p.text, bold=repo_band is Band.HIGH)
    note = " " + "incomplete scan"
    if security_incomplete(repo) and cols.name_w >= len(note) + 8:
        # the security scan did not cover everything: "no findings" could mislead, hence the text next to the name
        t.append(pad(repo.name, cols.name_w - len(note), name_style))
        t.append(note, style=Style(color=p.med))
    else:
        t.append(pad(repo.name, cols.name_w, name_style))
    t.append(" ")
    counts = repo.counts()
    guessed = only_guessed_high(repo)
    for sev in Severity:
        n = counts[sev]
        t.append(f"{n:>2}", style=Style(color=p.severity(sev)) if n else Style(color=p.dim))
        if sev is Severity.HIGH and guessed:
            # ▲? as on the repo card (#285): HIGH are only guesses, so the repo is in the MED group
            t.append("?", style=Style(color=p.severity(sev)))
        elif sev is not Severity.LOW:
            t.append(" ")
    t.append("   ")
    state = git_state(repo)
    state_style = (
        Style(color=p.muted)
        if state in ("clean", "archive")
        else Style(color=p.med if "no remote" not in state else p.high)
    )
    t.append(pad(state, GIT_W, state_style))
    if cols.show_host:
        t.append(" ")
        t.append(pad(host_text(repo, p, forge_labels), HOST_W))
    if cols.visibility:
        t.append(" ")
        t.append(pad(visibility_text(repo, p), vis_w()))
    if cols.show_activity:
        t.append(" ")
        t.append_text(activity_text(repo, p, now or datetime.now(UTC), stale_days))
    if cols.show_next:
        t.append(" ")
        t.append(pad(step or Text(), cols.next_w))
    return t


def group_header(group: Group, width: int, p: Palette, *, collapsed: bool, toggle_key: str) -> Text:
    color = (
        p.ignored
        if group.ignored
        else getattr(p, BAND_COLOR[group.band])
        if group.band
        else p.accent
    )
    label = f"── {group.label} · {len(group.repos)}"
    if group.note:
        label += f" {group.note}"
    if collapsed:
        label += f" collapsed · {toggle_key} expands"
    label += " "
    t = Text(label, style=Style(color=color, bold=True))
    line = p.ignored if group.ignored else p.border
    t.append("─" * max(0, width - len(label) - 1), style=Style(color=line))
    return t


def _columns_side_by_side(left: list[Text], right: list[Text], left_w: int) -> Text:
    out = Text()
    for i in range(max(len(left), len(right))):
        line = Text("\n  ")
        line.append_text(pad(left[i] if i < len(left) else Text(), left_w))
        if i < len(right):
            line.append("  ")
            line.append_text(right[i])
        out.append_text(line)
    return out


def preview_right_w(width: int) -> int:
    """Width of the right column of the "What to do" preview: the repo progress fits whole from ~130 columns."""
    return max(24, min(56, width * 9 // 20))


def preview_text(
    repo: RepoResult | None,
    width: int,
    p: Palette,
    limit: int = 4,
    *,
    key_of: Callable[[str], str] = lambda action: action,
    sent: str | None = None,
    progress: Text | None = None,
    hidden: Sequence[str] = (),
    compact: bool = False,
) -> Text:
    """Preview of the selected repo (#215): on the left why this score, on the right what to do about it.

    `sent` is the publishing state (e.g. "PR #41 waiting for CI"), `progress` the repo progress,
    `hidden` ids of checks hidden by the allowlist are not counted (passed by the caller)."""
    title = "── PREVIEW "
    if repo is not None:
        score = score_label(repo.score) + ("/100" if repo.score is not None else "")
        title = f"── PREVIEW · {repo.name} · {score} "
    t = Text(title, style=Style(color=p.accent, bold=True))
    t.append("─" * max(0, width - len(title)), style=Style(color=p.border))
    if repo is None:
        t.append("\n  select a repo (j/k)", style=Style(color=p.muted))
        return t
    findings = sorted(
        (f for f in repo.findings if f.check_id not in hidden),
        key=lambda f: (-f.severity.rank, not is_secret(f.check_id), f.check_id),
    )
    right_w = width - 2 if compact else preview_right_w(width)
    left_w = max(20, width - right_w - 6)
    head = Style(color=p.muted, bold=True)
    low = band(repo) in (Band.HIGH, Band.MEDIUM)
    left: list[Text] = [Text("WHY THE SCORE IS LOW" if low else "FINDINGS", style=head)]
    if not findings:
        left.append(Text("✓ no findings", style=Style(color=p.ok)))
    shown = findings[:limit]
    mark_w = 8
    id_w = min(20, max((len(f.check_id) for f in shown), default=0) + 1)
    if left_w - id_w - 3 - mark_w < 24:
        id_w = 0  # narrow preview: rather the whole message than the check id
    for f in shown:
        line = Text()
        line.append(f"{f.severity.symbol} ", style=Style(color=p.severity(f.severity)))
        msg_w = left_w - 2 - mark_w
        if id_w:
            line.append(pad(f.check_id, id_w, Style(color=p.text)))
            line.append(" ")
            msg_w -= id_w + 1
        line.append_text(pad(Text(f.message, style=Style(color=p.muted)), msg_w))
        if f.fixable:
            line.append(f"{'✓ treat':>{mark_w}}", style=Style(color=p.ok))
        else:
            line.append(f"{'manual':>{mark_w}}", style=Style(color=p.med))
        left.append(line)
    if len(findings) > limit:
        left.append(
            Text(
                more(len(findings) - limit) + " ({key} repo card)".format(key=key_of("open_card")),
                style=Style(color=p.muted),
            )
        )
    right: list[Text] = [Text("WHAT TO DO", style=head)]
    fixable, secrets, manual = fix_summary(repo)

    def action(key: str, text: str, color: str) -> None:
        line = Text(f"{key:<2}", style=Style(color=p.accent, bold=True))
        line.append(" ")
        line.append_text(pad(Text(text, style=Style(color=color)), right_w - 3))
        right.append(line)

    if repo.hosting_only:
        # the scan ran over a cached copy: treatment and publishing need a local clone (#285)
        action(key_of("screen_remote"), "clone (remote repos)", p.text)
        if fixable:
            action(
                "",
                f"after cloning, treatment fixes by itself: {more_fixes(fixable)}",
                p.muted,
            )
    elif fixable:
        action(
            key_of("open_fix"),
            f"treatment fixes by itself: {more_fixes(fixable)}",
            p.text,
        )
    if secrets:
        action(key_of("open_card"), f"card: {secrets_text(secrets)}", p.high)
    elif manual:
        action(key_of("open_card"), f"card: {manual_text(manual)}", p.muted)
    if not repo.hosting_only:
        action(
            key_of("publish_open"),
            "publishing: {what}".format(what=sent or "nothing to publish"),
            p.muted,
        )
    if progress is not None:
        right.append(progress)
    if compact:  # narrow terminal (#220): only "What to do"
        for line in right:
            t.append("\n  ")
            t.append_text(line)
        return t
    t.append_text(_columns_side_by_side(left, right, left_w))
    return t


def more_fixes(n: int) -> str:
    return plural(n, "{n} finding", "{n} findings").format(n=n)
