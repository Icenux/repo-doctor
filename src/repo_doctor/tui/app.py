"""Main Textual application of repo-doctor."""

from __future__ import annotations

import asyncio
import sys
from collections.abc import Callable, Iterable
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import TYPE_CHECKING, Any

from rich.style import Style
from rich.text import Text
from textual import events
from textual.app import App, SystemCommand
from textual.binding import Binding
from textual.notifications import SeverityLevel
from textual.worker import Worker, WorkerState

from repo_doctor import gitwrap, history, netpolicy, paths, words
from repo_doctor.config import Config, ConfigError, ConfigStore, RootConfig
from repo_doctor.gitwrap import configure_ssh
from repo_doctor.keymap import (
    BY_ID,
    KeymapError,
    build_keymap,
    key_label,
    migrate_overrides,
    textual_keys,
)
from repo_doctor.masking import install_log_redaction
from repo_doctor.models import RepoResult, ScanResult
from repo_doctor.scanner import ScanEvent, Scanner, ScanOptions
from repo_doctor.tui.bindings import bindings
from repo_doctor.tui.commands import RepoCommands
from repo_doctor.tui.next_step import FixBranch
from repo_doctor.tui.theme import PALETTE, THEME, THEME_NAME, Palette
from repo_doctor.words import plural

if TYPE_CHECKING:
    from rich.console import RenderableType
    from textual.screen import Screen

    from repo_doctor.publish import PublishStatus
    from repo_doctor.tui.screens.dashboard import DashboardScreen


@dataclass(frozen=True)
class StatusMessage:
    """Line in the status line above the keys (#214) – the result of the last action."""

    text: str
    level: str = "information"  # information, ok, warning, error, progress
    title: str = ""

    @property
    def message(self) -> str:  # same name as Textual Notification (tests, listings)
        return self.text


ScannerFactory = Callable[[Config, ScanOptions, Callable[[ScanEvent], None]], Scanner]
TERMINAL_WORKER_STATES = {WorkerState.SUCCESS, WorkerState.ERROR, WorkerState.CANCELLED}
CONFIG_WATCH_INTERVAL = 2.0  # seconds between checks whether config.toml changed from outside


class RepoDoctorApp(App[int]):
    CSS_PATH = "app.tcss"
    TITLE = "repo-doctor"
    ENABLE_COMMAND_PALETTE = True
    COMMANDS = App.COMMANDS | {RepoCommands}
    BINDINGS = [
        *[b for b in bindings("global") if b.id not in {"command_palette", "quit"}],
        Binding(
            BY_ID["command_palette"].key,
            "command_palette",
            "palette",
            show=False,
            priority=True,
            id="command_palette",
        ),
        Binding(BY_ID["quit"].key, "quit", "quit", show=False, priority=True, id="quit"),
    ]

    def __init__(
        self,
        *,
        store: ConfigStore | None = None,
        roots_override: list[str] | None = None,
        offline: bool = False,
        initial_result: ScanResult | None = None,
        auto_scan: bool = True,
        load_cache: bool = True,
        clock: Callable[[], datetime] | None = None,
        scanner_factory: ScannerFactory | None = None,
        history_delta: dict[str, int] | None = None,
        forge_transport: Any = None,
        schedule_backend: Any = None,
        update_checker: Callable[[], str | None] | None = None,
        tools_backend: Any = None,
        tools_hint: bool | None = None,
    ) -> None:
        super().__init__()
        from repo_doctor import schedule

        # install/remove/status of the scheduled scan (tests inject a replacement without systemd)
        self.schedule_backend: Any = schedule_backend or schedule
        install_log_redaction()
        gitwrap.reset_abort()  # a previous instance may have stopped running commands
        self.store = store or ConfigStore()
        self.config_error: str | None = None
        try:
            self.config = self.store.load()
        except ConfigError as err:
            self.config_error = str(err)
            self.config = Config()
        configure_ssh(batch_mode=self.config.ssh_batch_mode)
        netpolicy.configure(self.config.allow_http_hosts)
        self.roots_override = roots_override
        self._config_reload_error: str | None = None
        self.offline = offline
        self.auto_scan = auto_scan
        self.clock = clock or (lambda: datetime.now(UTC))
        self.scanner_factory = scanner_factory
        self.forge_transport = forge_transport
        self.result: ScanResult = initial_result or ScanResult()
        # a saved scan in another language (finding texts are built during the scan, e.g. by an older
        # version) is not shown –
        # the TUI scans again right after start instead (#230)
        self.stale_cache = False
        # folders from the command line: the saved scan belongs to other folders
        if initial_result is None and load_cache and not roots_override:
            cached = history.load_last_scan(language="en")
            if cached is not None:
                self.result = cached
            else:
                self.stale_cache = history.load_last_scan() is not None
        from repo_doctor import notify

        # last scheduled run (for the overview); not read in tests
        self.scheduled: notify.RunState | None = notify.load_state() if load_cache else None
        from repo_doctor import update

        # new version notice (network); in tests only an injected replacement
        self.update_checker = update_checker or (update.notice if load_cache else None)
        from repo_doctor import tools

        # state and installation of optional tools (tests inject a replacement)
        self.tools_backend: Any = tools_backend or tools
        self.tools_hint = load_cache if tools_hint is None else tools_hint
        # the change "since yesterday" belongs to the saved folders, not to a one-off command-line scan
        if history_delta is not None:
            self.history_delta = history_delta
        else:
            self.history_delta = {} if roots_override else history.previous_delta()
        self.scanner: Scanner | None = None
        self.scan_worker: Worker[Any] | None = None
        self.scan_total = 0
        self.scan_done = 0
        self.scan_current = ""
        self.selected_path: str | None = None
        from repo_doctor.tui.workflow_runner import WorkflowRunner

        # workflow "treat and carry through to merge" (#70) and its notifications
        self.workflows = WorkflowRunner(self)
        # for "Next step" on the overview (#215): fix branches (loaded in a thread)
        # and the last state from the Publishing fixes page (PR, CI)
        self.fix_branches: dict[str, FixBranch] = {}
        self.publish_cache: dict[str, PublishStatus] = {}
        self.keymap_error: str | None = None
        self.keymap_ids: dict[str, str] = build_keymap({})
        self.register_theme(THEME)
        self.theme = THEME_NAME
        self._dashboard: DashboardScreen | None = None
        # status line (#214): action results instead of pop-up messages
        self.status_log: list[StatusMessage] = []
        # Cleanup (#285): computed sizes are valid until the next scan, cleanup or reload
        self.cleanup_cache: list[Any] | None = None

    # ------------------------------------------------------------------ status line
    def get_system_commands(self, screen: Screen[Any]) -> Iterable[SystemCommand]:
        """System commands of the palette without "Theme": repo-doctor styles know only their own theme
        and with another one the application would crash on missing variables."""
        return (c for c in super().get_system_commands(screen) if c.title != "Theme")

    def notify(
        self,
        message: str,
        *,
        title: str = "",
        severity: SeverityLevel = "information",
        timeout: float | None = None,
        markup: bool = True,
    ) -> None:
        """Messages go to the status line; only errors (and long texts) stay as pop-ups.

        Without a status line (dialog, start) a classic pop-up message is shown."""
        bar = self._status_bar()
        plain = _plain(message, markup)
        if severity != "error" and bar is not None:
            self.status_log.append(StatusMessage(plain, severity, title))
            del self.status_log[:-50]
            bar.render_bar()
            # a multi-line or too long text would get lost in a single line
            if "\n" not in plain and len(plain) + 4 <= max(20, bar.size.width or self.size.width):
                return
        super().notify(
            message,
            title=title,
            severity=severity,
            timeout=timeout,
            markup=markup,
        )

    def _status_bar(self) -> Any:
        from repo_doctor.tui.widgets.keybar import KeyBar

        try:
            return self.screen.query_one(KeyBar)
        except Exception:
            return None

    def status_message(self) -> StatusMessage | None:
        """What to show in the status line: scan progress, otherwise the last message."""
        if self.scanning:
            done = f"Scanning {self.scan_done}/{self.scan_total}"
            return StatusMessage(
                f"{done} · {self.scan_current}" if self.scan_current else done, "progress"
            )
        if self.status_log:
            return self.status_log[-1]
        default = getattr(self.screen, "status_default", None)
        return default() if callable(default) else None

    def refresh_chrome(self) -> None:
        """Redraws the top bar and the status line of the current screen."""
        from repo_doctor.tui.widgets.chrome import TopBar
        from repo_doctor.tui.widgets.keybar import KeyBar

        try:
            screen = self.screen
        except Exception:
            return
        for bar in screen.query(TopBar):
            bar.refresh_bar()
        for keys in screen.query(KeyBar):
            keys.render_bar()

    # ------------------------------------------------------------------ vlastnosti
    def key(self, action_id: str) -> str:
        return key_label(action_id, self.keymap_ids)

    @property
    def palette(self) -> Palette:
        return PALETTE

    @property
    def roots(self) -> list[RootConfig]:
        if self.roots_override:
            return [RootConfig(path=p, depth=3) for p in self.roots_override]
        return self.config.roots

    @property
    def scanning(self) -> bool:
        return self.scan_worker is not None and self.scan_worker.is_running

    def now(self) -> datetime:
        return self.clock()

    def repo(self, path: str | None) -> RepoResult | None:
        if path is None:
            return None
        return next((r for r in self.result.repos if r.path == path), None)

    @property
    def selected_repo(self) -> RepoResult | None:
        return self.repo(self.selected_path)

    # ------------------------------------------------------------------ start
    def on_resize(self, event: events.Resize) -> None:
        self._check_width(event.size.width)

    def _check_width(self, width: int) -> None:
        """Below the minimum width a message covers the application (#220), it disappears once widened."""
        from repo_doctor.tui.screens.narrow import MIN_WIDTH, TooNarrowScreen

        try:
            screen = self.screen
        except Exception:
            return
        if isinstance(screen, TooNarrowScreen):
            if width >= MIN_WIDTH:
                self.pop_screen()
            else:
                screen.update_width(width)
        elif width < MIN_WIDTH:
            self.push_screen(TooNarrowScreen(width))

    def check_action(self, action: str, parameters: tuple[object, ...]) -> bool | None:
        """Only quitting gets through the narrow-terminal message (#220)."""
        from repo_doctor.tui.screens.narrow import TooNarrowScreen

        try:
            narrow = isinstance(self.screen, TooNarrowScreen)
        except Exception:
            narrow = False
        if narrow and action != "quit":
            return False
        return super().check_action(action, parameters)

    def on_mount(self) -> None:
        try:
            self.keymap_ids = build_keymap(self.config.keys)
            remapped = migrate_overrides(self.config.keys)
            overrides = {k: textual_keys(v) for k, v in self.keymap_ids.items() if k in remapped}
            if overrides:
                self.set_keymap(overrides)
        except KeymapError as err:
            self.keymap_error = str(err)
            self.notify(
                str(err),
                title="Error in [keys] – using default shortcuts",
                severity="error",
                timeout=20,
            )
        if self.config_error:
            self.notify(
                self.config_error, title="Invalid configuration", severity="error", timeout=20
            )
        from repo_doctor.tui.screens.dashboard import DashboardScreen

        # config.toml edited from outside (editor, MCP server) is loaded without a restart
        self.set_interval(CONFIG_WATCH_INTERVAL, self.reload_config_from_disk)
        self._dashboard = DashboardScreen()
        self.push_screen(self._dashboard)
        self.load_fix_branches()
        if not self.store.exists and not self.roots_override and not self.config_error:
            from repo_doctor.tui.screens.wizard import WizardScreen

            self.push_screen(WizardScreen())
        elif self.auto_scan and (
            self.config.ui.scan_on_start or self.stale_cache or self.roots_override
        ):
            self.start_scan()
        if self.update_checker is not None and self.config.updates.check and not self.offline:
            self.run_worker(self._check_update, thread=True, group="update", exit_on_error=False)
        if self.tools_hint:
            self.run_worker(self._hint_tools, thread=True, group="tools", exit_on_error=False)

    def load_fix_branches(self, paths: list[str] | None = None) -> None:
        """Finds the repos' fix branches in a thread (reads refs only); the overview then shows the next step."""
        from repo_doctor import publish

        repos = [
            r.path
            for r in self.result.repos
            if not r.hosting_only and not r.untrusted_owner and (paths is None or r.path in paths)
        ]
        if not repos:
            return
        config = self.config

        def work() -> None:
            found: dict[str, FixBranch | None] = {}
            for path in repos:
                try:
                    state = publish.fix_branch_state(gitwrap.Git(Path(path)), config)
                except (gitwrap.GitError, publish.PublishRefused, OSError):
                    state = None
                found[path] = FixBranch(*state) if state else None
            self.call_from_thread(self._fix_branches_loaded, found)

        self.run_worker(work, thread=True, group="fix-branches", exit_on_error=False)

    def _fix_branches_loaded(self, found: dict[str, FixBranch | None]) -> None:
        for path, branch in found.items():
            if branch is None:
                self.fix_branches.pop(path, None)
            else:
                self.fix_branches[path] = branch
        self._refresh_views()

    def remember_publish(self, path: str, status: PublishStatus) -> None:
        """State from the Publishing fixes page – the overview shows PR and CI from it (#215)."""
        self.publish_cache[path] = status
        if status.branch:
            pushed = status.pushed if status.remote else None
            self.fix_branches[path] = FixBranch(status.branch, pushed)
        else:
            self.fix_branches.pop(path, None)

    def _hint_tools(self) -> None:
        """Notes once that the secret scan would be more accurate with gitleaks."""
        marker = paths.cache_dir() / "tools-hint"
        if marker.exists() or self.tools_backend.find("gitleaks") is not None:
            return
        self.call_from_thread(
            self.notify,
            "The secret scan is faster and more accurate with gitleaks – install it on the Tools screen (key {key}).".format(
                key=self.key("screen_tools")
            ),
            title="Tip",
            timeout=12,
        )
        try:
            paths.ensure_private_dir(marker.parent)
            marker.touch()
        except OSError:
            pass

    def _check_update(self) -> None:
        if self.update_checker is None:  # pragma: no cover - guarded by on_mount
            return
        message = self.update_checker()
        if message:
            self.call_from_thread(self.notify, message, title="New version", timeout=15)

    @property
    def dashboard(self) -> DashboardScreen:
        if self._dashboard is None:  # pragma: no cover - created in on_mount
            raise RuntimeError("the dashboard does not exist yet")
        return self._dashboard

    # ------------------------------------------------------------------ konfigurace
    def config_changed(self, config: Config) -> None:
        self.config = config
        configure_ssh(batch_mode=config.ssh_batch_mode)
        netpolicy.configure(config.allow_http_hosts)
        for screen in self.screen_stack:
            refresh = getattr(screen, "on_config_changed", None)
            if callable(refresh):
                refresh()

    # ------------------------------------------------------------------ sken
    def _make_scanner(self, options: ScanOptions) -> Scanner:
        if self.scanner_factory is not None:
            return self.scanner_factory(self.config, options, self._on_scan_event)
        net = None
        if not options.offline and self.forge_transport is not None:
            from repo_doctor.scanner import NetServices

            net = NetServices.create(self.config, transport=self.forge_transport)
        return Scanner(self.config, options, on_event=self._on_scan_event, net=net)

    def reload_config_from_disk(self) -> None:
        """Reloads config.toml when someone other than the application changed it in the meantime.

        An invalid file is reported once and the current configuration stays in effect."""
        try:
            config = self.store.reload_if_changed()
        except ConfigError as err:
            if str(err) != self._config_reload_error:
                self._config_reload_error = str(err)
                self.notify(
                    str(err),
                    title="config.toml is invalid – the previous settings still apply",
                    severity="error",
                    timeout=20,
                )
            return
        if config is None:
            return
        self._config_reload_error = None
        keys_changed = config.keys != self.config.keys
        self.config_changed(config)
        self.notify(
            "config.toml changed – settings reloaded."
            + (" Changed shortcuts apply after a restart." if keys_changed else "")
        )

    def start_scan(self, repo_path: str | None = None, *, fetch: bool = False) -> None:
        self.reload_config_from_disk()  # always scan with the current configuration
        if self.scanning:
            self.notify(
                "A scan is already running ({key} cancels it).".format(key=self.key("cancel_scan")),
                severity="warning",
            )
            return
        roots = self.roots
        if not roots:
            self.notify(
                "No folders are configured – add them on the Folders screen ({key}).".format(
                    key=self.key("screen_folders")
                ),
                severity="warning",
            )
            return
        if fetch and self.offline:
            self.notify(
                "Fetch needs the network – turn off offline mode ({key}).".format(
                    key=self.key("toggle_offline")
                ),
                severity="warning",
            )
            return
        # fetch changes only remote-tracking refs (same as CLI `scan --fetch`); a scan of a single
        # repo is thorough (#300): fetch, hosting copy compared with the hosting, API without cache
        single = repo_path is not None
        options = ScanOptions(
            offline=self.offline,
            now=None,
            fetch=fetch or single,
            fresh=single and not self.offline,
            git_online=single,  # always fetches the current version of the repo, even in offline mode
        )
        self.scanner = self._make_scanner(options)
        self.scan_done, self.scan_total, self.scan_current = 0, 0, ""
        self._seen: set[str] = set()
        target = None
        if repo_path is not None:
            from repo_doctor.discovery import DiscoveredRepo

            existing = self.repo(repo_path)
            if existing is None:
                return
            target = [
                DiscoveredRepo(
                    path=Path(repo_path).resolve(), root=existing.root, display=repo_path
                )
            ]
        self.scan_worker = self.run_worker(
            self._scan(roots, target, full=repo_path is None, fetch=fetch),
            group="scan",
            exclusive=True,
        )
        self._refresh_views()

    async def _scan(
        self, roots: list[RootConfig], target: Any, *, full: bool, fetch: bool = False
    ) -> None:
        assert self.scanner is not None  # noqa: S101
        result = await self.scanner.run(roots, target)
        cancelled = result.cancelled or (self.scanner is not None and self.scanner.cancelled)
        if full and not cancelled:
            self.result = result
            self._results_changed(None)
            try:
                # one-off folders from the command line: neither the last scan nor the history changes
                if not self.roots_override:
                    history.save_last_scan(result)
                    history.record(
                        result,
                        keep=self.config.limits.history_size,
                        no_pulse_days=self.config.limits.no_pulse_days,
                    )
                    self.history_delta = history.previous_delta()
            except OSError as err:  # pragma: no cover
                self.notify(f"Cannot save the scan result: {err}", severity="warning")
        else:
            self.result.warnings = result.warnings or self.result.warnings
        if not full and not cancelled:
            await self._single_scan_notes(result)
        self.result.offline = self.offline
        self.scan_current = ""
        self._refresh_views()
        if full and not cancelled:
            self.load_fix_branches()
        if cancelled:
            self.notify("Scan cancelled – showing results so far.", severity="warning")
        else:
            n = sum(len(r.findings) for r in result.repos)
            self.notify(
                f"Scan finished: {len(result.repos)} repositories, {n} findings.",
                title="repo-doctor",
            )
            labels = self.config.forge_labels()
            for forge, issues in sorted(result.hosting_issues.items()):
                self.notify(
                    "Hosting {forge}: {issue}\nAll of them on the Hostings screen (key {key}).".format(
                        forge=labels.get(forge, forge),
                        issue=issues[0],
                        key=self.key("screen_forges"),
                    ),
                    severity="error",
                    timeout=15,
                )
            failed = [r.name for r in result.repos if "fetch" in r.errors]
            if (fetch or not full) and failed:
                self.notify(
                    "Fetch failed for {n} ({join}{v}) – the reason is in the repo card.".format(
                        n=words.repos(len(failed)),
                        join=", ".join(failed[:3]),
                        v="…" if len(failed) > 3 else "",
                    ),
                    severity="warning",
                    timeout=10,
                )

    async def _single_scan_notes(self, result: ScanResult) -> None:
        """After a scan of a single repo (#300): the current version of the repo should be checked.

        The scan fetched the hosting copy itself (if that fails, the card says why). A local clone behind
        the remote is offered a fast-forward catch-up and is then checked again."""
        for repo in result.repos:
            if repo.stale_copy is not None:
                self.notify(
                    f"{repo.name}: the current version can't be downloaded – {repo.stale_copy}.",
                    severity="error",
                    timeout=15,
                )
                continue
            if self.offline:
                self.notify(
                    "{name}: current version downloaded; network checks (vulnerabilities, hosting) are off in offline mode – {key} turns it off.".format(
                        name=repo.name, key=self.key("toggle_offline")
                    ),
                    timeout=10,
                )
            if repo.state.behind and not repo.hosting_only:
                await self._offer_catch_up(repo)

    async def _offer_catch_up(self, repo: RepoResult) -> None:
        """The local branch is behind the remote: offers catching up and a new scan (default Cancel)."""
        from repo_doctor import sync, words
        from repo_doctor.tui.screens.dialogs import ConfirmDialog

        st = await asyncio.to_thread(sync.status, Path(repo.path))
        behind = repo.state.behind or 0
        lag = plural(
            behind,
            "{name}: the local branch is {n} commit behind the remote",
            "{name}: the local branch is {n} commits behind the remote",
        ).format(name=repo.name, n=behind)
        if not st.can_fast_forward:
            self.notify(
                lag
                + f" and can't be caught up automatically ({st.reason or st.state}). Findings reflect the local state.",
                severity="warning",
                timeout=15,
            )
            return
        p = self.palette
        body = Text(lag + ".\n\n", style=Style(color=p.text))
        body.append(
            f"Catch up {st.branch} ← {st.upstream} ({words.files(len(st.files))}) and check the current version?\n",
            style=Style(color=p.text),
        )
        if st.kept:
            body.append(f"{sync.kept_note(st.kept)}\n", style=Style(color=p.med))
        body.append(
            "\nFast-forward only (git merge --ff-only): no merge commit, rebase, reset or push. Hooks don't run.\n",
            style=Style(color=p.muted),
        )

        def done(ok: bool | None) -> None:
            if ok:
                self.run_worker(self._catch_up(repo.path), group="sync-apply", exclusive=True)
            else:
                self.notify(
                    f"{repo.name}: not caught up – findings reflect the local state.",
                    severity="warning",
                )

        self.push_screen(ConfirmDialog("Catch up and scan", body, confirm_label="Catch up"), done)

    async def _catch_up(self, path: str) -> None:
        from repo_doctor import sync

        result = await asyncio.to_thread(sync.fast_forward, [Path(path)])
        if result.skipped:
            self.notify(f"Catching up failed: {result.skipped[0][1]}", severity="error")
            return
        for _path, files in result.restored:
            self.notify(sync.restored_note(files), severity="warning")
        self.start_scan(path)

    def on_worker_state_changed(self, event: Worker.StateChanged) -> None:
        # `_scan` redraws while the worker is still running (`scanning` is True then) – after it really
        # finishes, a last redraw must follow, otherwise the header stays at "scanning".
        if event.worker is self.scan_worker and event.state in TERMINAL_WORKER_STATES:
            self._refresh_views()

    def _on_scan_event(self, event: ScanEvent) -> None:
        if event.kind == "discovered":
            self.scan_total = event.total
        elif event.kind == "check":
            self.scan_current = f"{event.repo} · {event.check}"
        elif event.kind == "mirror":
            self.scan_current = f"downloading from the hosting: {event.repo}"
        elif event.kind == "repo_done" and event.result is not None:
            self.scan_done = event.done
            self._upsert(event.result)
            self._results_changed({event.result.path})
        self._refresh_views(throttle=event.kind == "check")

    def _results_changed(self, paths: set[str] | None) -> None:
        """Repo results changed (scan) – open repo screens are redrawn from the new data.

        Otherwise the repo card showed findings from the time it was opened and disagreed with
        treatment (which reads current results) (#230). `None` = everything changed (full scan)."""
        self.cleanup_cache = None
        for screen in self.screen_stack:
            hook = getattr(screen, "on_results_changed", None)
            if callable(hook):
                hook(paths)

    def _upsert(self, repo: RepoResult) -> None:
        repos = [r for r in self.result.repos if r.path != repo.path]
        repos.append(repo)
        self.result.repos = repos

    def _refresh_views(self, *, throttle: bool = False) -> None:
        if self._dashboard is not None and self._dashboard.is_attached:
            self._dashboard.refresh_data(light=throttle)
        self.refresh_chrome()

    def exit(
        self,
        result: int | None = None,
        return_code: int = 0,
        message: RenderableType | None = None,
    ) -> None:
        self.stop_work()
        super().exit(result, return_code, message)

    def on_inbox_changed(self) -> None:
        """Notifications or workflow progress changed – the overview redraws them."""
        self._refresh_views()

    def stop_work(self) -> None:
        """Stops all background work so the process does not wait for the scan after closing."""
        self.workflows.stop_all()
        if self.scanner is not None:
            self.scanner.cancel()
        gitwrap.abort_all()

    def cancel_scan(self) -> None:
        if not self.scanning or self.scanner is None:
            self.notify("No scan is running.")
            return
        self.scanner.cancel()

    # ------------------------------------------------------------------ akce
    def help_context(self) -> str:
        """Context of the topmost screen that has its own help (dialogs follow the screen below)."""
        for screen in reversed(self.screen_stack):
            context = getattr(screen, "help_context", None)
            if isinstance(context, str):
                return context
        return "global"

    def action_help(self) -> None:
        from repo_doctor.tui.screens.help import HelpScreen

        if not isinstance(self.screen, HelpScreen):
            self.push_screen(HelpScreen(self.help_context()))

    def action_help_all(self) -> None:
        from repo_doctor.tui.screens.help import HelpScreen

        if isinstance(self.screen, HelpScreen):
            self.screen.show("all")
        else:
            self.push_screen(HelpScreen(self.help_context(), "all"))

    def action_scan_all(self) -> None:
        self.start_scan()

    def action_scan_fetch(self) -> None:
        self.start_scan(fetch=True)

    def action_scan_repo(self) -> None:
        if self.selected_path is None:
            self.notify("No repo is selected.", severity="warning")
            return
        self.start_scan(self.selected_path)

    def toggle_ignored(self, repo: RepoResult) -> None:
        """Ignore repo / stop ignoring (#299): only the Dashboard look, saved in `[ui]`."""
        ignored = list(self.config.ui.ignored_repos)
        now_ignored = repo.path not in ignored
        if now_ignored:
            ignored.append(repo.path)
        else:
            ignored.remove(repo.path)
        try:
            config = self.store.set_value("ui", "ignored_repos", sorted(ignored) or None)
        except ConfigError as err:
            self.notify(str(err), severity="error")
            return
        self.config_changed(config)
        key = self.key("ignore_repo")
        self.notify(
            f"{repo.name} ignored – greyed out in the IGNORED group on the Dashboard, still scanned. {key} undoes it."
            if now_ignored
            else f"{repo.name} is no longer ignored."
        )

    def action_cancel_scan(self) -> None:
        self.cancel_scan()

    def action_toggle_offline(self) -> None:
        self.offline = not self.offline
        self.result.offline = self.offline
        state = "on – network checks will be skipped" if self.offline else "off"
        self.notify(
            "Offline mode {state}. {key} starts a new scan.".format(
                state=state, key=self.key("scan_all")
            )
        )
        self._refresh_views()

    def action_search(self) -> None:
        if self._in_wizard():
            return
        self._pop_to_dashboard()
        self.dashboard.open_search()

    def _in_wizard(self) -> bool:
        from repo_doctor.tui.screens.wizard import WizardScreen

        if isinstance(self.screen, WizardScreen):
            self.notify("Finish the wizard first (ctrl+s) or skip it (esc).", severity="warning")
            return True
        return False

    def action_go_back(self) -> None:
        from repo_doctor.tui.screens.dashboard import DashboardScreen

        if self._in_wizard():
            return

        if isinstance(self.screen, DashboardScreen):
            self.notify("Quit the application with {key}.".format(key=self.key("quit")))
        elif len(self.screen_stack) > 1:
            self.pop_screen()

    def action_go_home_screen(self) -> None:
        self.go_home()

    def _pop_to_dashboard(self) -> None:
        from repo_doctor.tui.screens.dashboard import DashboardScreen

        while len(self.screen_stack) > 2 and not isinstance(self.screen, DashboardScreen):
            self.pop_screen()

    def go_home(self) -> bool:
        """Returns to the overview (not in the wizard). Returns whether it succeeded."""
        if self._in_wizard():
            return False
        self._pop_to_dashboard()
        return True

    def action_open_screen(self, name: str) -> None:
        from repo_doctor.tui.screens import (
            cleanup,
            export,
            folders,
            forges,
            remote,
            settings,
            sync,
            tools,
        )

        factories: dict[str, Callable[[], Any]] = {
            "folders": folders.FoldersScreen,
            "forges": forges.ForgesScreen,
            "remote": remote.RemoteScreen,
            "settings": settings.SettingsScreen,
            "export": export.ExportScreen,
            "cleanup": cleanup.CleanupScreen,
            "sync": sync.SyncScreen,
            "tools": tools.ToolsScreen,
        }
        if self.go_home():
            self.push_screen(factories[name]())

    def open_detail(self, path: str) -> None:
        from repo_doctor.tui.screens.detail import DetailScreen

        self.selected_path = path
        if self.go_home():
            self.push_screen(DetailScreen(path))

    def refuse_hosting_only(self, path: str) -> bool:
        """Repo only on the hosting (cached copy) – refuses writing with instructions. True = refused."""
        repo = self.repo(path)
        if repo is None or not repo.hosting_only:
            return False
        self.notify(
            "{name} exists only on the hosting – it was scanned from a cached copy. Clone it to fix or push (Remote repos, {key}).".format(
                name=repo.name, key=self.key("screen_remote")
            ),
            severity="warning",
            timeout=8,
        )
        return True

    def open_publish(self, path: str) -> None:
        from repo_doctor.tui.screens.publish import PublishScreen

        if self.refuse_hosting_only(path):
            return
        self.selected_path = path
        self.push_screen(PublishScreen(path))

    def open_fix(self, path: str, focus_check: str | None = None) -> None:
        from repo_doctor.tui.screens.fix import FixScreen

        if self.refuse_hosting_only(path):
            return
        self.selected_path = path
        self.push_screen(FixScreen(path, focus_check))


def _plain(message: str, markup: bool) -> str:
    """Message text without Rich markup (the status line is plain text)."""
    if not markup:
        return str(message)
    from rich.errors import MarkupError
    from rich.text import Text

    try:
        return Text.from_markup(str(message)).plain
    except MarkupError:
        return str(message)


def run(roots_override: list[str] | None) -> int:
    store = ConfigStore()
    try:
        config = store.load()
    except ConfigError as err:
        print(err, file=sys.stderr)
        return 2
    try:
        build_keymap(config.keys)
    except KeymapError as err:
        print(err, file=sys.stderr)
        print(
            f"Fix the [keys] section in {paths.config_file()}",
            file=sys.stderr,
        )
        return 2
    app = RepoDoctorApp(store=store, roots_override=roots_override)
    code = app.run()
    return code or 0
