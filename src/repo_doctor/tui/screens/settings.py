"""Settings: checks, limits, allowlist, theme, editor… Saved immediately when the value is valid."""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

from rich.style import Style
from rich.text import Text
from textual import on, work
from textual.app import ComposeResult
from textual.containers import Horizontal, VerticalScroll
from textual.geometry import Region
from textual.widgets import Button, DataTable, Input, Label, Select, SelectionList, Static
from textual.widgets.selection_list import Selection

from repo_doctor import schedule
from repo_doctor.allowstats import allow_stats, kind_label, noisy_summary
from repo_doctor.checks import all_checks
from repo_doctor.config import MCP_WRITES, ConfigError, LimitsConfig
from repo_doctor.tui.bindings import bindings
from repo_doctor.tui.screens.base import BaseScreen, deliver, notify_from_thread
from repo_doctor.tui.screens.dialogs import ConfirmDialog
from repo_doctor.tui.util import available_editors, editor_installed, home_path, resolve_editor
from repo_doctor.tui.widgets.chrome import TopBar
from repo_doctor.tui.widgets.forms import IntRange, PositiveNumber, split_list
from repo_doctor.tui.widgets.keybar import KeyBar

if TYPE_CHECKING:
    from repo_doctor.tui.app import RepoDoctorApp

EDITOR_AUTO = "__auto__"
EDITOR_CUSTOM = "__custom__"

LIMIT_LABELS: dict[str, str] = {
    "large_file_mb": "large file (MB)",
    "binary_file_kb": "binary outside LFS (KB)",
    "stale_branch_days": "stale branch (days)",
    "stash_days": "forgotten stash (days)",
    "no_pulse_days": "inactive repo (days without commits)",
    "stale_pr_days": "inactive PR (days)",
    "history_timeout_s": "history scan limit (s)",
    "git_timeout_s": "git command limit (s)",
    "history_size": "scan history (count)",
    "http_cache_minutes": "hosting API cache (min)",
    "registry_cache_hours": "registry and OSV cache (h)",
    "max_file_kb": "max. file for secret scan (KB)",
}
FLOAT_LIMITS = {"large_file_mb", "history_timeout_s", "git_timeout_s"}

# MCP: writes that can be allowed for the assistant (keys from `config.MCP_WRITES`), and ready-made connections.
MCP_WRITE_LABELS: dict[str, str] = {
    "fix_branch": "fix branch (fix_branch) – nothing is pushed",
    "allowlist": "allowlist exception (allowlist_add)",
    "sync": "fast-forward a repo (sync_ff)",
    "publish": "push the fix branch and PR/MR (publish_fix) – uses the network",
}
MCP_CLAUDE_CODE = "claude mcp add repo-doctor -- repo-doctor mcp"
MCP_CLAUDE_DESKTOP = (
    '{ "mcpServers": { "repo-doctor": { "command": "repo-doctor", "args": ["mcp"] } } }'
)


class SettingsScreen(BaseScreen):
    help_context = "settings"
    BINDINGS = [*BaseScreen.BINDINGS, *bindings("settings")]

    @property
    def rd(self) -> RepoDoctorApp:
        return self.app  # type: ignore[return-value]

    def compose(self) -> ComposeResult:
        yield TopBar()
        cfg = self.rd.config
        with VerticalScroll(classes="page panel form", id="settings") as page:
            page.border_title = " settings "
            yield Static(
                Text(
                    f"Changes are saved immediately to {home_path(str(self.rd.store.path))}",
                    style=Style(color=self.rd.palette.muted),
                )
            )
            yield Label("Scheduled scan")
            yield Static("checking status…", id="schedule-status", classes="hint")
            with Horizontal(classes="row"):
                yield Select(
                    compact=True,
                    options=[("weekly (Monday)", "weekly"), ("daily", "daily")],
                    value="weekly",
                    allow_blank=False,
                    id="schedule-interval",
                )
                yield Input(compact=True, value="08:00", id="schedule-time", classes="short")
            with Horizontal(classes="row"):
                yield Button("Enable", id="schedule-install", compact=True)
                yield Button("Disable", id="schedule-remove", compact=True)
                yield Button("Test notification", id="schedule-test", compact=True)
            yield Label("Scan on application start")
            yield Select(
                compact=True,
                options=[("off – show the last result", "off"), ("on", "on")],
                value="on" if cfg.ui.scan_on_start else "off",
                allow_blank=False,
                id="scan_on_start",
            )
            yield Label("Editor")
            yield Static(
                "Key {key} in the repo card opens the finding's file at its line – for manually fixing what cannot be fixed automatically.".format(
                    key=self.rd.key("open_editor")
                ),
                classes="hint",
            )
            editors = available_editors()
            known = {cmd for cmd, _ in editors}
            choice = (
                EDITOR_AUTO
                if not cfg.ui.editor
                else cfg.ui.editor
                if cfg.ui.editor in known
                else EDITOR_CUSTOM
            )
            yield Select(
                compact=True,
                options=[
                    ("automatic ($VISUAL / $EDITOR)", EDITOR_AUTO),
                    *[(label, cmd) for cmd, label in editors],
                    ("custom command…", EDITOR_CUSTOM),
                ],
                value=choice,
                allow_blank=False,
                id="editor-choice",
            )
            editor_input = Input(
                compact=True,
                value=cfg.ui.editor if choice == EDITOR_CUSTOM else "",
                placeholder="e.g. code --wait or /opt/editor/bin/ed",
                id="editor",
            )
            editor_input.display = choice == EDITOR_CUSTOM
            yield editor_input
            yield Static(id="editor-info", classes="hint")
            yield Label("CLI exit code threshold (fail-on)")
            yield Select(
                compact=True,
                options=[("▲ HIGH", "high"), ("◆ MEDIUM", "medium"), ("● LOW", "low")],
                value=cfg.checks.fail_on.value,
                allow_blank=False,
                id="fail_on",
            )
            yield Label("License for the license-missing fix")
            yield Select(
                compact=True,
                options=[(x, x) for x in ("MIT", "ISC", "BSD-2-Clause", "Unlicense")],
                value=cfg.license,
                allow_blank=False,
                id="license",
            )
            yield Label("Custom fix templates (folder, optional)")
            yield Input(
                compact=True,
                value=cfg.templates_dir or "",
                placeholder="~/.config/repo-doctor/templates",
                id="templates_dir",
            )
            yield Label("Active checks (space toggles)")
            yield SelectionList[str](
                *[
                    Selection(f"{c.id}  · {c.title}", c.id, c.id not in cfg.checks.disabled)
                    for c in all_checks()
                ],
                id="checks",
            )
            yield Label("Limits")
            for key, label in LIMIT_LABELS.items():
                validator = (
                    PositiveNumber()
                    if key in FLOAT_LIMITS
                    else IntRange(0 if "cache" in key else 1, 1_000_000)
                )
                yield Static(label, classes="hint")
                yield Input(
                    compact=True,
                    value=str(getattr(cfg.limits, key)),
                    validators=[validator],
                    id=f"limit-{key}",
                )
            yield Label("Ignored paths in repos (glob, comma-separated)")
            yield Input(
                compact=True,
                value=", ".join(cfg.ignore_paths),
                placeholder="vendor/**, docs/examples/**",
                id="ignore_paths",
            )
            yield Label("Ignored repositories (name or glob, comma-separated)")
            yield Input(compact=True, value=", ".join(cfg.ignore_repos), id="ignore_repos")
            yield Label("Hosts with unencrypted http allowed (allow_http_hosts, comma-separated)")
            yield Static(
                "Only for a trusted network (Tailscale/VPN) – the hosting token is sent over http too. Hostname, *.domain, IP (e.g. 100.101.102.103) or a CIDR network, without a port and without http://.",
                classes="hint",
            )
            yield Input(
                compact=True,
                value=", ".join(cfg.allow_http_hosts),
                placeholder="git.tailnet-name.ts.net, 100.64.0.0/10",
                id="allow_http_hosts",
            )
            yield Label("Your terms for the personal data check (my_terms, comma-separated)")
            yield Static(
                "Name, login, machine and server names. They are searched for in the files and history of repos and always masked in the output. They are stored only in your configuration.",
                classes="hint",
            )
            yield Input(
                compact=True,
                value=", ".join(cfg.my_terms),
                placeholder="User, nekdo, git.example.ts.net",
                id="my_terms",
            )
            yield Label("MCP server for AI assistants")
            yield Static(
                "The assistant (Claude Code, Claude Desktop…) starts `repo-doctor mcp` itself – here you only set what it may do. A change applies from the next server start (restart it in the client).",
                classes="hint",
            )
            yield Select(
                compact=True,
                options=[
                    ("offline only (default)", "off"),
                    ("network checks too (OSV, hosts)", "on"),
                ],
                value="on" if cfg.mcp.network else "off",
                allow_blank=False,
                id="mcp_network",
            )
            yield Select(
                compact=True,
                options=[
                    ("only repos in watched folders (default)", "on"),
                    ("other repos by path too", "off"),
                ],
                value="on" if cfg.mcp.restrict_to_roots else "off",
                allow_blank=False,
                id="mcp_restrict",
            )
            yield Static(
                "The default is read-only. An enabled write only shows a preview first and runs after confirmation; it never forces, never merges and writes only inside watched folders. Secrets and e-mails are always masked in the output.",
                classes="hint",
            )
            mcp_writes: list[Selection[str]] = [
                Selection(MCP_WRITE_LABELS[w], w, w in cfg.mcp.writes) for w in MCP_WRITES
            ]
            yield SelectionList[str](*mcp_writes, id="mcp_writes")
            with Horizontal(classes="row"):
                yield Button("Copy command for Claude Code", id="mcp-copy-code", compact=True)
                yield Button("Copy JSON for Claude Desktop", id="mcp-copy-desktop", compact=True)
            yield Static(
                f"{MCP_CLAUDE_CODE}\n{MCP_CLAUDE_DESKTOP}", classes="hint", id="mcp-snippets"
            )
            yield Label("Optional tools")
            yield Static(
                "Manage gitleaks, clipboard, browser and notifications on the Tools screen (key {key}).".format(
                    key=self.rd.key("screen_tools")
                ),
                classes="hint",
                id="tools-hint",
            )
            yield Label("Finding allowlist (d removes the selected one)")
            yield DataTable(id="allowlist", cursor_type="row")
            yield Static("", classes="hint", id="allow-stats")
            yield Static("", classes="error", id="settings-error")
        yield KeyBar(
            [
                ("space", "toggle"),
                ("tab", "next field"),
                "settings_allow_remove",
            ]
        )

    @work(thread=True, exclusive=True, group="schedule-status")
    def refresh_schedule(self) -> None:
        from repo_doctor import notify

        backend = self.rd.schedule_backend
        try:
            st = backend.status()
        except Exception as err:
            text = f"cannot determine status: {type(err).__name__}"
        else:
            if st.installed:
                text = (
                    "on" if st.active else "installed but inactive"
                ) + f" · {schedule.describe(st.schedule)}"
                parsed = schedule.parse_calendar(st.schedule)
                if parsed:
                    deliver(self, self._show_schedule, *parsed)
                if st.next_run:
                    text += f" · next run {st.next_run}"
            elif not st.systemd:
                text = "off · user systemd is not available here (repo-doctor schedule install prints a cron line)"
            else:
                text = "off"
        last = self.rd.scheduled or notify.load_state()
        if last is not None:
            text += "\nlast run {replace} · {v}".format(
                replace=last.ts[:16].replace("T", " "), v=last.changes or "no changes"
            )
        deliver(self, self._schedule_status, text)

    def _schedule_status(self, text: str) -> None:
        self.query_one("#schedule-status", Static).update(text)

    def _show_schedule(self, interval: str, time: str) -> None:
        """The fields show the actually installed schedule, not the defaults."""
        self.query_one("#schedule-interval", Select).value = interval
        self.query_one("#schedule-time", Input).value = time

    @on(Button.Pressed, "#schedule-install")
    def _schedule_install(self) -> None:
        interval = str(self.query_one("#schedule-interval", Select).value)
        time = self.query_one("#schedule-time", Input).value.strip()
        try:
            when = schedule.on_calendar("weekly" if interval == "weekly" else "daily", time)
        except schedule.ScheduleError as err:
            self.notify(str(err), severity="error")
            return
        unit = schedule.unit_dir()
        body = Text(
            "\nWrites a user systemd timer (no root):\n  {home_path}\n  {home_path2}\n\nOnCalendar={when} ({describe})\nRuns `repo-doctor scan --scheduled`; notifies only about changes.\n".format(
                home_path=home_path(str(unit / "repo-doctor.service")),
                home_path2=home_path(str(unit / "repo-doctor.timer")),
                when=when,
                describe=schedule.describe(when),
            )
        )

        def done(ok: bool | None) -> None:
            if ok:
                self.do_schedule("install", interval, time)

        self.app.push_screen(
            ConfirmDialog("Enable the scheduled scan", body, confirm_label="Enable"), done
        )

    @on(Button.Pressed, "#schedule-remove")
    def _schedule_remove(self) -> None:
        def done(ok: bool | None) -> None:
            if ok:
                self.do_schedule("remove", "", "")

        self.app.push_screen(
            ConfirmDialog(
                "Disable the scheduled scan",
                Text("\nStops and deletes the repo-doctor user systemd timer.\n"),
                confirm_label="Disable",
            ),
            done,
        )

    @on(Button.Pressed, "#schedule-test")
    def _schedule_test(self) -> None:
        self.do_schedule("test", "", "")

    @work(thread=True, exclusive=True, group="schedule-action")
    def do_schedule(self, action: str, interval: str, time: str) -> None:
        from repo_doctor import notify

        backend = self.rd.schedule_backend
        severity = "information"
        try:
            if action == "install":
                backend.install(interval, time)
                message = "Scheduled scan enabled (user systemd timer)."
            elif action == "remove":
                message = (
                    "Scheduled scan disabled."
                    if backend.remove()
                    else "The scheduled scan was not enabled."
                )
            else:
                results = notify.deliver(self.rd.config.notify, "Test notification – it works.")
                if not results:
                    message, severity = (
                        "No channel is configured ([notify] in config.toml).",
                        "warning",
                    )
                else:
                    message = " · ".join(
                        f"{'✓' if d.ok else '✗'} {d.channel} {d.detail}".strip() for d in results
                    )
                    severity = "information" if all(d.ok for d in results) else "warning"
        except backend.ScheduleError as err:
            message, severity = str(err), "error"
        notify_from_thread(self, message, severity=severity, timeout=12)
        self.refresh_schedule()

    def on_mount(self) -> None:
        table = self.query_one("#allowlist", DataTable)
        table.add_columns("hash", "check", "repo", "type", "reason")
        self._fill_allowlist()
        self.refresh_schedule()
        self._show_editor()
        self.query_one("#scan_on_start", Select).focus()

    def _show_editor(self) -> None:
        cmd, source = resolve_editor(self.rd.config.ui.editor)
        text = f"Will run: {cmd} (from: {source})"
        if not editor_installed(cmd):
            text += " – ⚠ not installed, choose another"
        self.query_one("#editor-info", Static).update(text)

    def _fill_allowlist(self) -> None:
        table = self.query_one("#allowlist", DataTable)
        table.clear()
        for entry in self.rd.config.allowlist:
            table.add_row(
                entry.hash,
                entry.check or "—",
                entry.repo or "—",
                kind_label(entry.kind),
                entry.reason,
                key=entry.hash,
            )
        if not self.rd.config.allowlist:
            table.add_row("—", "", "", "", "empty (hide a finding with key a in the repo card)")
        self._fill_allow_stats()

    def _fill_allow_stats(self) -> None:
        """Which checks are hidden most often as false positives (#257) – from config.toml only."""
        stats = allow_stats(self.rd.config.allowlist)
        if stats.noisy:
            text = f"Most often hidden as false positives: {noisy_summary(stats)}"
        elif stats.total:
            text = "No finding is hidden as a false positive."
        else:
            text = ""
        if text:
            text += " (counted from config.toml only, nothing is sent anywhere)"
        self.query_one("#allow-stats", Static).update(text)

    def _save(self, fn: Any, *args: Any) -> bool:
        err = self.query_one("#settings-error", Static)
        try:
            config = fn(*args)
        except ConfigError as exc:
            err.update(str(exc))
            return False
        err.update("")
        self.rd.config_changed(config)
        return True

    @on(Select.Changed)
    def _select(self, event: Select.Changed) -> None:
        store = self.rd.store
        wid, value = event.select.id, event.value
        if wid == "scan_on_start" and (value == "on") != self.rd.config.ui.scan_on_start:
            self._save(store.set_value, "ui", "scan_on_start", value == "on")
        elif wid == "editor-choice":
            editor_input = self.query_one("#editor", Input)
            editor_input.display = value == EDITOR_CUSTOM
            if value == EDITOR_CUSTOM:
                editor_input.focus()
                return
            new = None if value == EDITOR_AUTO else str(value)
            if new != self.rd.config.ui.editor and self._save(store.set_value, "ui", "editor", new):
                self._show_editor()
        elif wid == "mcp_network" and (value == "on") != self.rd.config.mcp.network:
            self._save(store.set_value, "mcp", "network", value == "on")
        elif wid == "mcp_restrict" and (value == "on") != self.rd.config.mcp.restrict_to_roots:
            self._save(store.set_value, "mcp", "restrict_to_roots", value == "on")
        elif wid == "fail_on" and value != self.rd.config.checks.fail_on.value:
            self._save(store.set_value, "checks", "fail_on", value)
        elif wid == "license" and value != self.rd.config.license:
            self._save(store.set_top, "license", value)

    @on(Input.Changed)
    def _input(self, event: Input.Changed) -> None:
        wid = event.input.id or ""
        store = self.rd.store
        if event.validation_result is not None and not event.validation_result.is_valid:
            self.query_one("#settings-error", Static).update(
                "; ".join(event.validation_result.failure_descriptions)
            )
            return
        value = event.value.strip()
        if wid.startswith("limit-"):
            key = wid[6:]
            number: float | int = float(value) if key in FLOAT_LIMITS else int(value)
            if getattr(self.rd.config.limits, key) != number:
                self._save(store.set_value, "limits", key, number)
        elif wid == "editor" and value != (self.rd.config.ui.editor or ""):
            if self._save(store.set_value, "ui", "editor", value or None):
                self._show_editor()
        elif wid == "templates_dir" and value != (self.rd.config.templates_dir or ""):
            self._save(store.set_top, "templates_dir", value or None)
        elif wid in ("ignore_paths", "ignore_repos", "allow_http_hosts", "my_terms"):
            items = split_list(value)
            if items != getattr(self.rd.config, wid):
                self._save(store.set_top, wid, items or None)

    @on(SelectionList.SelectionHighlighted)
    def _follow_highlight(self, event: SelectionList.SelectionHighlighted[str]) -> None:
        """The check lists have no scrollbar of their own (#285: two side by side) – the page
        scrolls so that the selected row is visible."""
        lst = event.selection_list
        if event.selection_index is None or not lst.is_mounted:
            return
        page = self.query_one("#settings", VerticalScroll)
        top = lst.virtual_region.y + event.selection_index
        page.scroll_to_region(Region(0, top, 1, 1), animate=False, immediate=True)

    @on(SelectionList.SelectedChanged, "#checks")
    def _checks(self, event: SelectionList.SelectedChanged[str]) -> None:
        enabled = set(event.selection_list.selected)
        disabled = sorted(c.id for c in all_checks() if c.id not in enabled)
        if disabled != sorted(self.rd.config.checks.disabled):
            self._save(self.rd.store.set_value, "checks", "disabled", disabled or None)

    @on(SelectionList.SelectedChanged, "#mcp_writes")
    def _mcp_writes(self, event: SelectionList.SelectedChanged[str]) -> None:
        enabled = set(event.selection_list.selected)
        writes = [w for w in MCP_WRITES if w in enabled]
        if writes != list(self.rd.config.mcp.writes):
            self._save(self.rd.store.set_value, "mcp", "writes", writes or None)

    @on(Button.Pressed, "#mcp-copy-code")
    def _mcp_copy_code(self) -> None:
        self.app.copy_to_clipboard(MCP_CLAUDE_CODE)  # OSC 52
        self.notify("Command copied – paste it into a terminal.")

    @on(Button.Pressed, "#mcp-copy-desktop")
    def _mcp_copy_desktop(self) -> None:
        self.app.copy_to_clipboard(MCP_CLAUDE_DESKTOP)
        self.notify("JSON copied – paste it into claude_desktop_config.json.")

    def action_settings_allow_remove(self) -> None:
        table = self.query_one("#allowlist", DataTable)
        if self.focused is not table:
            self.notify("Move to the allowlist table first (tab).", severity="warning")
            return
        if not self.rd.config.allowlist or table.row_count == 0:
            return
        entry = self.rd.config.allowlist[min(table.cursor_row, len(self.rd.config.allowlist) - 1)]

        def done(ok: bool | None) -> None:
            if ok and self._save(self.rd.store.remove_allow, entry.hash):
                self._fill_allowlist()
                self.notify(
                    f"Removed from the allowlist – the finding shows again after the next scan ({entry.check})."
                )

        self.app.push_screen(
            ConfirmDialog(
                "Remove from allowlist",
                "\nRemove exception {hash} ({v})?\nReason: {reason}\n".format(
                    hash=entry.hash, v=entry.check or "?", reason=entry.reason
                ),
                confirm_label="Remove",
                danger=True,
            ),
            done,
        )


__all__ = ["LIMIT_LABELS", "LimitsConfig", "SettingsScreen"]
