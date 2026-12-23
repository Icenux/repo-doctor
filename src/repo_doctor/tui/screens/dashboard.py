"""Dashboard screen (triage)."""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import replace
from typing import TYPE_CHECKING, Any

from rich.style import Style
from rich.text import Text
from textual import on
from textual.app import ComposeResult
from textual.binding import Binding
from textual.containers import Horizontal, Vertical
from textual.events import Resize
from textual.screen import Screen
from textual.widgets import Input, OptionList, Static
from textual.widgets.option_list import Option

from repo_doctor.config import ConfigError
from repo_doctor.models import Category, RepoResult, Severity
from repo_doctor.publish import PublishStatus
from repo_doctor.scoring import Band
from repo_doctor.tui.bindings import bindings
from repo_doctor.tui.next_step import Waiting, next_step, publish_step, waiting
from repo_doctor.tui.progress import repo_progress
from repo_doctor.tui.screens.base import ChromeMixin, NavMixin
from repo_doctor.tui.triage_model import (
    GROUP_LABELS,
    SORT_COLUMNS,
    SORT_LABELS,
    TriageState,
    build_groups,
    forge_key,
)
from repo_doctor.tui.util import home_path, pad
from repo_doctor.tui.widgets.chrome import TopBar, now_text, progress_text
from repo_doctor.tui.widgets.keybar import KeyBar
from repo_doctor.tui.widgets.panel import split_title
from repo_doctor.tui.widgets.triage import (
    NAME_MIN as MIN_NAME_W,
)
from repo_doctor.tui.widgets.triage import (
    NEXT_MIN,
    Columns,
    group_header,
    header_text,
    preview_right_w,
    preview_text,
    repo_row,
    step_text,
)
from repo_doctor.tui.widgets.vitals import Vitals, vitals_text
from repo_doctor.words import more as more_text
from repo_doctor.words import plural, repositories

if TYPE_CHECKING:
    from repo_doctor.tui.app import RepoDoctorApp, StatusMessage

SIDEBAR_W = 24
SCROLLBAR_GAP = 2  # triage list scrollbar + one space before it
SIDEBAR_MIN_WIDTH = (
    100  # a narrower terminal hides the left panel (otherwise the table would not fit)
)
WAITING_SHOWN = 4  # how many "Running and waiting" items the left panel shows (two lines each)
NEXT_FULL = 40  # "commit changes, then f treatment", "⏎ card · 2 secrets by hand" in full
SCAN_ANIMATION_INTERVAL = 0.12  # seconds between frames of the scan bar animation
# short forms for the bar; full labels are in the help and the palette
# screens are in the top bar (#214); the bar drops items from the right, less important ones are at the end
DASH_KEYS: list[str | tuple[str, str]] = [
    ("open_card", "repo card"),
    ("open_fix", "treatment"),
    ("scan_all", "scan all"),
    ("scan_repo", "scan repo"),
    ("search", "search"),
    ("ignore_repo", "ignore / unignore"),
    ("toggle_preview", "preview"),
    ("collapse_band", "collapse"),
    ("toggle_offline", "offline"),
]


class SideBar(OptionList):
    DEFAULT_CSS = """
    SideBar { width: 24; border: round $rd-border; padding: 0 0; background: $background; scrollbar-size-vertical: 0; }
    SideBar:focus { border: round $accent; }
    """


class TriageList(OptionList):
    DEFAULT_CSS = """
    TriageList { border: none; padding: 0; height: 1fr; background: $background; scrollbar-size-vertical: 1; }
    TriageList:focus { border: none; }
    """


def fit_title(title: str, count: int, width: int) -> str:
    """Block heading with a count that does not wrap: "X · 3" → "X 3" → "X" (long labels)."""
    options = [f"{title} · {count}", f"{title} {count}", title] if count else [title]
    return next((t for t in options if len(t) <= width), title)


class DashboardScreen(ChromeMixin, NavMixin, Screen[Any]):
    help_context = "dashboard"
    BINDINGS = [
        *bindings("nav"),
        *bindings("dashboard"),
        Binding("escape", "escape", "cancel search", show=False),
    ]

    def __init__(self) -> None:
        super().__init__()
        self.state = TriageState()
        self._row_paths: list[str | None] = []
        self._row_groups: list[str | None] = []
        self._scan_frame = 0

    @property
    def rd(self) -> RepoDoctorApp:
        return self.app  # type: ignore[return-value]

    def compose(self) -> ComposeResult:
        yield TopBar()
        yield Vitals(id="vitals")
        with Horizontal(id="body"):
            yield SideBar(id="sidebar")
            with Vertical(id="triage-panel"):
                yield Input(
                    compact=True,
                    placeholder="search repository names and findings…",
                    id="search",
                    classes="hidden",
                )
                yield Static(id="triage-header")
                yield TriageList(id="triage")
                yield Static(id="preview")
        yield KeyBar(DASH_KEYS)

    def on_mount(self) -> None:
        self.state.group_by = self.rd.config.ui.group_by
        self.refresh_data()
        self.query_one(TriageList).focus()
        self.set_interval(SCAN_ANIMATION_INTERVAL, self._animate_scan)

    def _animate_scan(self) -> None:
        if self.rd.scanning:
            self._scan_frame += 1
            self.refresh_data(light=True)

    def on_resize(self, event: Resize) -> None:
        self.refresh_data()

    def on_config_changed(self) -> None:
        self.refresh_data()

    def on_screen_resume(self) -> None:
        self.refresh_data()
        self.rd.refresh_chrome()

    # ------------------------------------------------------------------ kostra (#214)
    def crumbs(self) -> list[str]:
        from repo_doctor.tui.widgets.chrome import tab_label

        return [tab_label("dashboard"), repositories(len(self.rd.result.repos))]

    def chrome_right(self, width: int) -> Text | None:
        return now_text(self.rd, width)

    def status_default(self) -> StatusMessage | None:
        """Without a newer message: the result of the last scan and the change since yesterday."""
        from repo_doctor.tui.app import StatusMessage

        result = self.rd.result
        if result.finished_at is None:
            return None
        text = f"Scan finished {result.finished_at.astimezone():%H:%M} · {repositories(len(result.repos))}"
        labels = {"high": "▲ HIGH", "medium": "◆ MED", "low": "● LOW"}
        delta = [
            f"{'+' if v > 0 else '−'}{abs(v)} {labels[k]}"
            for k in ("high", "medium", "low")
            if (v := self.rd.history_delta.get(k))
        ]
        if delta:
            text += " · " + "since yesterday: {delta}".format(delta="  ".join(delta))
        return StatusMessage(text, "ok")

    # ------------------------------------------------------------------ rendering
    @property
    def width(self) -> int:
        return self.app.size.width

    def _sidebar_visible(self) -> bool:
        return self.width >= SIDEBAR_MIN_WIDTH

    def refresh_data(self, *, light: bool = False) -> None:
        if not self.is_mounted:
            return
        app = self.rd
        p = app.palette
        limits = app.config.limits
        vitals = self.query_one(Vitals)
        split_title(vitals, "summary")
        vitals.update(
            vitals_text(
                app.result,
                p,
                max(20, self.width - 4),
                no_pulse_days=limits.no_pulse_days,
                scanning=app.scanning,
                done=app.scan_done,
                total=app.scan_total,
                current=app.scan_current,
                keys=(app.key("scan_all"), app.key("cancel_scan")),
                forge_labels=app.config.forge_labels(),
                scheduled=app.scheduled,
                frame=self._scan_frame,
            )
        )
        if light:
            return
        sidebar = self.query_one(SideBar)
        sidebar.display = self._sidebar_visible()
        panel = self.query_one("#triage-panel")
        sort = "sorted: {v} {v2}".format(
            v=SORT_LABELS[self.state.sort], v2="↓" if self.state.reverse else "↑"
        )
        split_title(
            panel,
            "TRIAGE"
            if self.state.group_by == "triage"
            else f"GROUPS · {GROUP_LABELS[self.state.group_by]}",
            sort,
        )
        if sidebar.display:
            self._render_sidebar()
        self._render_triage()

    def _columns(self) -> Columns:
        # Panel border and padding (4) + list scrollbar (1) + space before it (1):
        # the table ends before the scrollbar and does not overlap it.
        panel_w = self.width - (SIDEBAR_W if self._sidebar_visible() else 0) - 4 - SCROLLBAR_GAP
        cols = Columns(
            width=panel_w,
            show_activity=self.width >= 150,
            show_host=self.width >= 80,
            show_visibility=self.width >= 80,
        )

        def tight(c: Columns, next_min: int = NEXT_MIN) -> bool:
            return c.name_w < MIN_NAME_W or c.next_w < next_min

        # When space is short, we sacrifice ACTIVITY first, then HOSTING and finally
        # VISIBILITY: the repo name and the next step matter more (#215). Activity stays
        # only when the next step fits whole. Visibility (public repo) is about risk,
        # so it stays longer than the hosting name (which is also in the left panel, #285).
        if cols.show_activity and tight(cols, NEXT_FULL):
            cols = replace(cols, show_activity=False)
        if cols.show_host and tight(cols):
            cols = replace(cols, show_host=False)
        if cols.show_visibility and tight(cols):
            cols = replace(cols, show_visibility=False)
        return cols

    # ------------------------------------------------------------------ next step (#215)
    def _status(self, path: str) -> PublishStatus | None:
        return self.rd.publish_cache.get(path)

    def _waiting(self) -> list[Waiting]:
        app = self.rd
        return waiting(app.result.repos, app.workflows.live, app.fix_branches, app.publish_cache)

    def _step_text(self, repo: RepoResult, width: int) -> Text:
        app = self.rd
        step = next_step(
            repo,
            live=app.workflows.live.get(repo.path),
            branch=app.fix_branches.get(repo.path),
            status=self._status(repo.path),
            fix_key=app.key("open_fix"),
        )
        return step_text(step, app.palette, app.key, width)

    def _hidden_text(self, hidden: int) -> Text:
        """Line below the list: how many repos the filter hides and how to turn it off."""
        app = self.rd
        f = self.state.filters
        names: list[str] = []
        if f.problems_only:
            names.append(
                "“problem repos only” ({key} shows them)".format(key=app.key("problems_only"))
            )
        if f.min_severity is not None:
            names.append(f"“{f.min_severity.short} and above”")
        if f.category is not None:
            names.append(f"“{f.category.label}”")
        if f.root:
            names.append("folder “{root}”".format(root=f.root.rstrip("/").rsplit("/", 1)[-1]))
        if f.forge:
            names.append(f"hosting “{f.forge}”")
        if f.query:
            names.append(f"search “{f.query}” (Esc clears)")
        count = plural(hidden, "{n} repo hidden", "{n} repos hidden").format(n=hidden)
        text = "{count} by the filter {names}".format(count=count, names=", ".join(names))
        return Text(f"  {text}", style=Style(color=app.palette.muted))

    def _render_triage(self) -> None:
        app = self.rd
        p = app.palette
        cols = self._columns()
        self.query_one("#triage-header", Static).update(header_text(cols, p))
        self._render_running()
        lst = self.query_one(TriageList)
        previous = app.selected_path
        prev_index = lst.highlighted
        labels = app.config.forge_labels()
        now = app.now()
        stale_days = app.config.limits.no_pulse_days
        ignored = set(app.config.ui.ignored_repos)
        groups = build_groups(app.result, self.state, labels, ignored)
        options: list[Option] = []
        self._row_paths, self._row_groups = [], []
        key = app.keymap_ids.get("collapse_band", "z")
        for g in groups:
            collapsed = g.key in self.state.collapsed
            # an expanded header is not a cursor stop (#215); a collapsed one can be selected and expanded
            options.append(
                Option(
                    group_header(g, cols.width, p, collapsed=collapsed, toggle_key=key),
                    id=f"g:{g.key}",
                    disabled=not collapsed,
                )
            )
            self._row_paths.append(None)
            self._row_groups.append(g.key)
            if not collapsed:
                for r in g.repos:
                    step = self._step_text(r, cols.next_w) if cols.show_next else None
                    options.append(
                        Option(
                            repo_row(
                                r,
                                cols,
                                p,
                                labels,
                                now=now,
                                stale_days=stale_days,
                                step=step,
                                ignored=r.path in ignored,
                            ),
                            id=f"r:{r.path}",
                        )
                    )
                    self._row_paths.append(r.path)
                    self._row_groups.append(g.key)
            options.append(Option("", disabled=True))
            self._row_paths.append(None)
            self._row_groups.append(None)
        shown = sum(len(g.repos) for g in groups)
        hidden = len(app.result.repos) - shown
        if hidden and self.state.filters.active():
            options.append(Option(self._hidden_text(hidden), disabled=True))
            self._row_paths.append(None)
            self._row_groups.append(None)
        if not shown:
            msg = (
                "No repos match the filter."
                if self.state.filters.active()
                else "No scan yet – press {key} and repo-doctor checks all repos in the watched folders.".format(
                    key=app.key("scan_all")
                )
            )
            options.insert(0, Option(Text(f"  {msg}", style=Style(color=p.muted)), disabled=True))
            self._row_paths.insert(0, None)
            self._row_groups.insert(0, None)
        lst.clear_options()
        lst.add_options(options)
        target = None
        if previous and previous in self._row_paths:
            target = self._row_paths.index(previous)
        elif (
            prev_index is not None
            and prev_index < len(options)
            and not options[prev_index].disabled
        ):
            target = prev_index
        else:
            target = next((i for i, path in enumerate(self._row_paths) if path), None)
            if target is None:
                target = next((i for i, o in enumerate(options) if not o.disabled), None)
        if target is not None:
            lst.highlighted = target
        visible = [p for p in self._row_paths if p]
        if app.selected_path not in visible:
            # the selected repo disappeared from the view (filter, search) – it must not stay selected invisibly
            hl = lst.highlighted
            app.selected_path = (
                self._row_paths[hl] if hl is not None and hl < len(self._row_paths) else None
            )
            if app.selected_path is None and visible:
                app.selected_path = visible[0]
        self._update_preview()

    def _render_running(self) -> None:
        """In a narrower terminal (without the left panel) "Running and waiting" is in the status line (#220)."""
        self.rd.refresh_chrome()

    def status_right(self) -> Text | None:
        """Right part of the status line: "Running and waiting" when the left panel is hidden."""
        items = [] if self._sidebar_visible() else self._waiting()
        if not items:
            return None
        p = self.rd.palette
        t = Text(
            f"RUNNING AND WAITING · {len(items)}: ",
            style=Style(color=p.accent, bold=True),
        )
        for i, w in enumerate(items):
            if i:
                t.append(" · ", style=Style(color=p.dim))
            t.append(f"{w.mark} {w.name}", style=Style(color=self._level_color(w.level)))
        return t

    def _level_color(self, level: str) -> str:
        p = self.rd.palette
        return {"high": p.high, "med": p.med, "ok": p.ok, "accent": p.accent}.get(level, p.muted)

    @property
    def preview_shown(self) -> bool:
        return self.rd.config.ui.show_preview

    def action_toggle_preview(self) -> None:
        """Hides or shows the preview below the list (#285); the state is saved to `[ui]`."""
        shown = not self.preview_shown
        try:
            config = self.rd.store.set_value("ui", "show_preview", shown)
        except ConfigError as err:
            self.notify(str(err), severity="error")
            return
        self.rd.config_changed(config)  # redraws this screen too
        key = self.rd.key("toggle_preview")
        self.notify(
            f"Preview shown – {key} hides it." if shown else f"Preview hidden – {key} shows it."
        )

    def _update_preview(self) -> None:
        app = self.rd
        preview = self.query_one("#preview", Static)
        preview.display = self.preview_shown
        if not preview.display:
            return
        width = self._columns().width
        repo = app.selected_repo
        sent = progress = None
        if repo is not None:
            status = self._status(repo.path)
            branch = app.fix_branches.get(repo.path)
            live = app.workflows.live.get(repo.path)
            step = publish_step(status, branch)
            sent = f"⟳ {live}" if live else step[0] if step else None
            if status is None and branch is not None:
                status = PublishStatus(
                    branch=branch.name,
                    pushed=branch.pushed,
                    remote="?" if branch.pushed is not None else None,
                    no_remote=not repo.remotes,
                )
            elif status is None and not repo.remotes:
                # without a remote: the path goes only through a local merge (#230)
                status = PublishStatus(no_remote=True)
            compact = not self._sidebar_visible()
            right_w = width - 2 if compact else preview_right_w(width)
            progress = progress_text(
                app, repo_progress(status, hosting_only=repo.hosting_only), right_w
            )
        self.query_one("#preview", Static).update(
            preview_text(
                repo,
                width,
                app.palette,
                key_of=app.key,
                sent=sent,
                progress=progress,
                compact=not self._sidebar_visible(),
            )
        )

    def _render_sidebar(self) -> None:
        app = self.rd
        p = app.palette
        f = self.state.filters
        sb = self.query_one(SideBar)
        w = SIDEBAR_W - 3
        hl = sb.highlighted
        opts: list[Option] = []

        def head(text: str) -> None:
            opts.append(Option(Text(text, style=Style(color=p.accent, bold=True)), disabled=True))

        def item(
            label: str,
            count: str,
            oid: str,
            *,
            active: bool = False,
            dim: bool = False,
            mark: bool = True,
            key: str = "",
            color: str | None = None,
            prefix: str = "",
        ) -> None:
            left = (("▸ " if active else "  ") if mark else "") + label
            right_w = len(count) + (len(key) + 2 if key else 0)
            t = Text(prefix, style=Style(color=p.text))
            t.append(
                pad(left, w - right_w - len(prefix)).plain,
                style=Style(color=color or (p.dim if dim else p.text), bold=active),
            )
            t.append(count, style=Style(color=p.muted))
            if key:
                t.append(f"{key:>{len(key) + 2}}", style=Style(color=p.accent))
            opts.append(Option(t, id=oid))

        self._waiting_block(opts, head, w)
        head("FOLDERS")
        roots = app.roots
        for root in roots:
            n = sum(1 for r in app.result.repos if r.root == root.path)
            name = home_path(str(root.expanded)).rstrip("/").rsplit("/", 1)[-1] or root.path
            item(
                name,
                f"{n}" if root.enabled else "off",
                f"root:{root.path}",
                active=f.root == root.path,
                dim=not root.enabled,
            )
        if not roots:
            opts.append(
                Option(
                    Text(
                        "  none ({key} adds)".format(key=app.key("screen_folders")),
                        style=Style(color=p.muted),
                    ),
                    disabled=True,
                )
            )
        opts.append(Option("", disabled=True))
        head("HOSTINGS")
        counts: dict[str, int] = {}
        for r in app.result.repos:
            counts[forge_key(r)] = counts.get(forge_key(r), 0) + 1
        forge_names = app.config.forge_labels()
        shown = sorted(
            ((forge_names.get(k, k), k) for k in counts if k != "-"),
            key=lambda pair: pair[0].lower(),
        )
        for label, forge in shown:
            sym = "◆" if forge in forge_names else "·"
            item(f"{sym} {label}", str(counts[forge]), f"forge:{forge}", active=f.forge == forge)
        if "-" in counts:
            item("○ no remote", str(counts["-"]), "forge:-", active=f.forge == "-")
        opts.append(Option("", disabled=True))
        head("FILTER")
        sev_keys = {
            Severity.HIGH: "filter_high",
            Severity.MEDIUM: "filter_medium",
            Severity.LOW: "filter_low",
        }
        for sev, action in sev_keys.items():
            # counted like the groups: a HIGH guess is MED (#252), so "▲ HIGH" matches the group
            n = sum(1 for r in app.result.repos if any(x.band_severity is sev for x in r.findings))
            item(
                f"{sev.symbol} {sev.short}",
                f" {n}",
                f"f:sev:{sev.value}",
                mark=False,
                key=app.key(action),
                color=p.severity(sev),
                prefix="■ " if f.min_severity is sev else "□ ",
            )
        item(
            ("■" if f.problems_only else "□") + " problems only",
            "",
            "f:problems",
            mark=False,
            key=app.key("problems_only"),
        )
        item(
            ("■" if self.state.group_by != "triage" else "□") + " group",
            "",
            "f:group",
            mark=False,
            key=app.key("group_cycle"),
        )
        # "category" off, only the category name on – with the key a longer text would not fit
        item(
            ("■ " + f.category.label) if f.category is not None else "□ " + "category",
            "",
            "f:category",
            mark=False,
            key=app.key("filter_category"),
        )
        sb.clear_options()
        sb.add_options(opts)
        if hl is not None and hl < len(opts) and not opts[hl].disabled:
            sb.highlighted = hl

    def _waiting_block(self, opts: list[Option], head: Callable[[str], None], width: int) -> None:
        """RUNNING AND WAITING at the top of the left panel (#215): running fixes, failed CI,
        branches and PRs waiting for the next step and unread treatment events."""
        app = self.rd
        p = app.palette
        runner = app.workflows
        items = self._waiting()
        unread = [e for e in runner.inbox.entries if not e.read]
        total = len(items) + len(unread)
        head(fit_title("RUNNING AND WAITING", total, width))

        def two_lines(mark: str, name: str, text: str, color: str, oid: str) -> None:
            first = Text(pad(f"{mark} {name}", width).plain, style=Style(color=color, bold=True))
            opts.append(Option(first, id=oid))
            second = Text(pad(f"  {text}", width).plain, style=Style(color=p.muted))
            opts.append(Option(second, disabled=True))

        for w in items[:WAITING_SHOWN]:
            two_lines(w.mark, w.name, w.text, self._level_color(w.level), f"w:{w.path}")
        colors = {"ok": p.ok, "warn": p.med, "error": p.high, "info": p.text}
        marks = {"ok": "✓", "warn": "!", "error": "✗", "info": "·"}
        room = max(0, WAITING_SHOWN - len(items))
        for e in unread[:room]:
            two_lines(
                marks.get(e.level, "·"),
                e.repo_name,
                e.text.splitlines()[0] if e.text else "",
                colors.get(e.level, p.text),
                f"n:{e.id}",
            )
        rest = total - min(len(items), WAITING_SHOWN) - min(len(unread), room)
        if rest > 0:
            opts.append(
                Option(Text(f"  {more_text(rest)}", style=Style(color=p.muted)), disabled=True)
            )
        if not total:
            opts.append(
                Option(Text("  nothing running", style=Style(color=p.muted)), disabled=True)
            )
        if unread:
            opts.append(
                Option(
                    Text(
                        pad("{key} mark all read".format(key=app.key("inbox_read")), width).plain,
                        style=Style(color=p.muted),
                    ),
                    id="n:all",
                )
            )
        opts.append(Option("", disabled=True))

    def _open_notification(self, oid: str) -> None:
        runner = self.rd.workflows
        if oid == "n:all":
            runner.inbox.mark_read()
            self.refresh_data()
            return
        if oid.startswith("w:"):
            path = oid[2:]
        else:
            entry = runner.inbox.get(oid[2:])
            if entry is None:
                return
            runner.inbox.mark_read(entry.id)
            path = entry.repo_path
            self.refresh_data()
        if self.rd.repo(path) is None:
            self.notify(
                "The repo is no longer in the scan results – run a scan ({key}).".format(
                    key=self.rd.key("scan_all")
                ),
                severity="warning",
            )
            return
        self.rd.open_publish(path)

    def action_inbox_read(self) -> None:
        self.rd.workflows.inbox.mark_read()
        self.refresh_data()

    # ------------------------------------------------------------------ events
    @on(OptionList.OptionHighlighted, "#triage")
    def _highlighted(self, event: OptionList.OptionHighlighted) -> None:
        self._highlight_changed()

    def _highlight_changed(self) -> None:
        idx = self.query_one(TriageList).highlighted
        if idx is not None and 0 <= idx < len(self._row_paths) and self._row_paths[idx]:
            self.rd.selected_path = self._row_paths[idx]
            self._update_preview()

    @on(OptionList.OptionSelected, "#triage")
    def _selected(self, event: OptionList.OptionSelected) -> None:
        idx = event.option_index
        path = self._row_paths[idx] if 0 <= idx < len(self._row_paths) else None
        if path:
            self.rd.open_detail(path)
        elif 0 <= idx < len(self._row_groups):
            group = self._row_groups[idx]
            if group and group in self.state.collapsed:
                self._toggle_group(group)  # ⏎ on a collapsed header expands it

    @on(OptionList.OptionSelected, "#sidebar")
    def _sidebar_selected(self, event: OptionList.OptionSelected) -> None:
        oid = event.option.id or ""
        f = self.state.filters
        if oid.startswith(("n:", "w:")):
            self._open_notification(oid)
            return
        if oid.startswith("root:"):
            value = oid[5:]
            f.root = None if f.root == value else value
        elif oid.startswith("forge:"):
            value = oid[6:]
            f.forge = None if f.forge == value else value
        elif oid == "f:problems":
            self.action_problems_only()
            return
        elif oid == "f:group":
            self.action_group_cycle()
            return
        elif oid.startswith("f:sev:"):
            self._severity_filter(Severity(oid[6:]))
            return
        elif oid == "f:category":
            self.action_filter_category()
            return
        self.refresh_data()

    @on(Input.Changed, "#search")
    def _search_changed(self, event: Input.Changed) -> None:
        self.state.filters.query = event.value.strip()
        self._render_triage()

    @on(Input.Submitted, "#search")
    def _search_submitted(self) -> None:
        self.query_one(TriageList).focus()

    # ------------------------------------------------------------------ akce
    def open_search(self) -> None:
        search = self.query_one("#search", Input)
        search.remove_class("hidden")
        search.focus()

    def action_escape(self) -> None:
        search = self.query_one("#search", Input)
        if not search.has_class("hidden") or self.state.filters.query:
            search.value = ""
            self.state.filters.query = ""
            search.add_class("hidden")
            self.query_one(TriageList).focus()
            self._render_triage()

    def _toggle_group(self, key: str) -> None:
        """Collapses or expands a group; the cursor stays on a collapsed header,
        after expanding it moves to the first repo of the group (the header is not a stop, #215)."""
        expanding = key in self.state.collapsed
        if expanding:
            self.state.collapsed.discard(key)
        else:
            self.state.collapsed.add(key)
        self._render_triage()
        lst = self.query_one(TriageList)
        ids = [o.id for o in lst.options]
        if f"g:{key}" not in ids:
            return
        head = ids.index(f"g:{key}")
        if expanding and head + 1 < len(ids) and self._row_paths[head + 1]:
            lst.highlighted = head + 1
        else:
            lst.highlighted = head
        self._highlight_changed()

    def _jump_repo(self, *, to_end: bool) -> bool:
        """`g`/`G` in the list jump to the first/last repo, not to a group header – `⏎`
        on a header would collapse the group (#199)."""
        lst = self.query_one(TriageList)
        if self.focused is not lst:
            return False
        rows = [i for i, path in enumerate(self._row_paths) if path]
        if not rows:
            return False
        lst.highlighted = rows[-1] if to_end else rows[0]
        return True

    def action_cursor_top(self) -> None:
        if not self._jump_repo(to_end=False):
            super().action_cursor_top()

    def action_cursor_bottom(self) -> None:
        if not self._jump_repo(to_end=True):
            super().action_cursor_bottom()

    def action_collapse_band(self) -> None:
        idx = self.query_one(TriageList).highlighted
        if idx is not None and idx < len(self._row_groups) and self._row_groups[idx]:
            self._toggle_group(self._row_groups[idx])  # type: ignore[arg-type]
        elif Band.NONE.value in self.state.collapsed:
            self._toggle_group(Band.NONE.value)

    def action_open_card(self) -> None:
        if self.rd.selected_repo is not None:
            self.rd.open_detail(self.rd.selected_repo.path)

    def action_publish_open(self) -> None:
        repo = self.rd.selected_repo
        if repo is None:
            self.notify("Select a repo first.", severity="warning")
            return
        self.rd.open_publish(repo.path)

    def action_open_fix(self) -> None:
        repo = self.rd.selected_repo
        if repo is None:
            self.notify("Select a repo first.", severity="warning")
            return
        self.rd.open_fix(repo.path)

    def action_ignore_repo(self) -> None:
        repo = self.rd.selected_repo
        if repo is None:
            self.notify("Select a repo first.", severity="warning")
            return
        self.rd.toggle_ignored(repo)

    def action_sort_cycle(self) -> None:
        i = SORT_COLUMNS.index(self.state.sort)
        self.state.sort = SORT_COLUMNS[(i + 1) % len(SORT_COLUMNS)]
        self.state.reverse = False
        self.refresh_data()

    def action_sort_reverse(self) -> None:
        self.state.reverse = not self.state.reverse
        self.refresh_data()

    def _severity_filter(self, sev: Severity) -> None:
        f = self.state.filters
        f.min_severity = None if f.min_severity is sev else sev
        self.refresh_data()

    def action_filter_high(self) -> None:
        self._severity_filter(Severity.HIGH)

    def action_filter_medium(self) -> None:
        self._severity_filter(Severity.MEDIUM)

    def action_filter_low(self) -> None:
        self._severity_filter(Severity.LOW)

    def action_problems_only(self) -> None:
        self.state.filters.problems_only = not self.state.filters.problems_only
        self.refresh_data()

    def action_group_cycle(self) -> None:
        order = ["triage", "root", "forge", "remote"]
        self.state.group_by = order[(order.index(self.state.group_by) + 1) % len(order)]  # type: ignore[assignment]
        self.refresh_data()

    def action_filter_category(self) -> None:
        """Categories in a cycle: all → first → … → last → all."""
        cats: list[Category | None] = [None, *Category]
        f = self.state.filters
        f.category = cats[(cats.index(f.category) + 1) % len(cats)]
        self.refresh_data()

    def set_category(self, category: Category | None) -> None:
        self.state.filters.category = category
        self.refresh_data()

    def select_repo(self, path: str) -> None:
        self.rd.selected_path = path
        self.state.filters = type(self.state.filters)()
        self.state.collapsed.clear()
        self.refresh_data()

    def visible_repos(self) -> list[RepoResult]:
        return [r for p in self._row_paths if p and (r := self.rd.repo(p)) is not None]
