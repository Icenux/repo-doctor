"""Sync: state of repos against the remote and "Quick catch-up" (only `git merge --ff-only`).

The only screen that changes the working tree – and only by fast-forward, after confirmation
(default choice Cancel). Fetch is a separate action (`f`) and follows the network rules.
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING

from rich.style import Style
from rich.text import Text
from textual import work
from textual.app import ComposeResult
from textual.binding import Binding
from textual.containers import Vertical
from textual.widgets import DataTable, Static

from repo_doctor import words
from repo_doctor.sync import (
    STATE_LABELS,
    SyncResult,
    SyncStatus,
    fast_forward,
    kept_note,
    restored_note,
    status,
    update_state,
)
from repo_doctor.tui.bindings import bindings
from repo_doctor.tui.screens.base import BaseScreen, deliver, notify_from_thread
from repo_doctor.tui.screens.dialogs import ConfirmDialog
from repo_doctor.tui.widgets.chrome import TopBar
from repo_doctor.tui.widgets.keybar import KeyBar

if TYPE_CHECKING:
    from repo_doctor.tui.app import RepoDoctorApp


@dataclass
class Row:
    status: SyncStatus
    selected: bool


class SyncScreen(BaseScreen):
    help_context = "sync"
    BINDINGS = [
        *BaseScreen.BINDINGS,
        *[b for b in bindings("sync") if b.id != "sync_apply"],
        *[
            Binding(
                b.key, b.action, b.description, key_display=b.key_display, priority=True, id=b.id
            )
            for b in bindings("sync")
            if b.id == "sync_apply"
        ],
    ]

    def __init__(self) -> None:
        super().__init__()
        self.rows: list[Row] = []
        self.loaded = False

    @property
    def rd(self) -> RepoDoctorApp:
        return self.app  # type: ignore[return-value]

    def compose(self) -> ComposeResult:
        yield TopBar()
        with Vertical(classes="page panel") as page:
            page.border_title = " sync "
            yield Static(id="sync-note", classes="page-header")
            table: DataTable[str | Text] = DataTable(id="sync", cursor_type="row")
            yield table
            yield Static(id="sync-summary")
        yield KeyBar(["sync_fetch", "sync_toggle", "sync_apply"])

    def on_mount(self) -> None:
        p = self.rd.palette
        self.query_one("#sync-note", Static).update(
            Text(
                "Fast-forward = only git merge --ff-only for clean repos on a tracked branch that are behind. Never a merge commit, rebase, reset or push. {key} fetches news first.".format(
                    key=self.rd.key("sync_fetch")
                ),
                style=Style(color=p.muted),
            )
        )
        self.query_one("#sync-summary", Static).update(
            Text("Checking status…", style=Style(color=p.muted))
        )
        self.load(fetch=False)
        self.query_one(DataTable).focus()

    def _paths(self) -> list[Path]:
        out = []
        for repo in self.rd.result.repos:
            if repo.hosting_only:  # the hosting copy is compared during the scan
                continue
            path = Path(repo.path).expanduser()
            if path.is_dir():
                out.append(path)
        return out

    @work(thread=True, exclusive=True, group="sync-load")
    def load(self, fetch: bool) -> None:
        if fetch and self.rd.offline:
            notify_from_thread(
                self,
                "Fetch needs the network – turn off offline mode ({key}).".format(
                    key=self.rd.key("toggle_offline")
                ),
                severity="warning",
            )
            fetch = False
        statuses = [status(p, fetch=fetch) for p in self._paths()]
        order = {
            "behind": 0,
            "diverged": 1,
            "ahead": 2,
            "no-upstream": 3,
            "detached": 4,
            "error": 5,
            "untrusted": 6,
            "clean": 7,
        }
        statuses.sort(key=lambda s: (order.get(s.state, 9), s.name))
        deliver(self, self._loaded, statuses, fetch)

    def _loaded(self, statuses: list[SyncStatus], fetched: bool) -> None:
        self.rows = [Row(s, s.can_fast_forward) for s in statuses]
        self.loaded = True
        self._share_state(statuses)
        self.refresh_table()
        failed = [s.name for s in statuses if s.fetch_error]
        if fetched and failed:
            self.notify(
                "Fetch failed for {len} {plural} ({join}{v}) – the reason is in the status column.".format(
                    len=len(failed),
                    plural=words.plural(len(failed), "repos", "repos"),
                    join=", ".join(failed[:3]),
                    v="…" if len(failed) > 3 else "",
                ),
                severity="warning",
            )

    def _share_state(self, statuses: list[SyncStatus]) -> None:
        """The live state against the remote is written into the scan results so the overview shows it the same way (#285)."""
        by_path = {Path(r.path).expanduser(): r for r in self.rd.result.repos if not r.hosting_only}
        changed: set[str] = set()
        for st in statuses:
            repo = by_path.get(st.path)
            if repo is not None:
                update_state(repo.state, st)
                changed.add(repo.path)
        if changed:
            self.rd._results_changed(changed)
            self.rd._refresh_views()

    def refresh_table(self) -> None:
        p = self.rd.palette
        table = self.query_one(DataTable)
        row_i = table.cursor_row
        table.clear(columns=True)
        table.add_columns(" ", "repo", "branch", "↓ ↑", "status")
        colors = {"behind": p.accent, "diverged": p.high, "ahead": p.med, "clean": p.ok}
        for row in self.rows:
            s = row.status
            mark = (
                Text(
                    "[x]" if row.selected else "[ ]",
                    style=Style(color=p.ok if row.selected else p.muted),
                )
                if s.can_fast_forward
                else Text(" · ", style=Style(color=p.dim))
            )
            state = Text(STATE_LABELS[s.state], style=Style(color=colors.get(s.state, p.muted)))
            if s.can_fast_forward:
                state.append(
                    f" → {words.commits(s.behind)}, {words.files(len(s.files))}",
                    style=Style(color=p.text),
                )
            elif s.reason and s.state != "clean":
                state.append(f" · {s.reason}", style=Style(color=p.muted))
            if s.fetch_error:
                state.append(
                    f" · fetch: {s.fetch_error}",
                    style=Style(color=p.high),
                )
            table.add_row(
                mark,
                s.name,
                s.branch or "—",
                f"{s.behind} {s.ahead}" if s.upstream else "—",
                state,
                key=str(s.path),
            )
        if not self.rows and self.loaded:
            table.add_row(
                "",
                Text("no repos in the scan results", style=Style(color=p.muted)),
                "",
                "",
                "",
            )
        if table.row_count:
            table.move_cursor(row=min(row_i, table.row_count - 1))
        chosen = self.chosen()
        self.query_one("#sync-summary", Static).update(
            Text(
                f"selected {words.repos(len(chosen))} · catches up {words.commits(sum(s.behind for s in chosen))} · {words.files(sum(len(s.files) for s in chosen))}",
                style=Style(color=p.text),
            )
        )

    def chosen(self) -> list[SyncStatus]:
        return [r.status for r in self.rows if r.selected and r.status.can_fast_forward]

    def action_sync_fetch(self) -> None:
        self.query_one("#sync-summary", Static).update(
            Text("Fetching (git fetch)…", style=Style(color=self.rd.palette.muted))
        )
        self.load(fetch=True)

    def action_sync_toggle(self) -> None:
        table = self.query_one(DataTable)
        if not self.rows or table.row_count == 0:
            return
        row = self.rows[min(table.cursor_row, len(self.rows) - 1)]
        if not row.status.can_fast_forward:
            self.notify(
                row.status.reason or "This repo cannot be fast-forwarded.", severity="warning"
            )
            return
        row.selected = not row.selected
        self.refresh_table()

    def action_sync_apply(self) -> None:
        chosen = self.chosen()
        if not chosen:
            self.notify("No repo to catch up is selected.", severity="warning")
            return
        p = self.rd.palette
        body = Text("\nFast-forward (git merge --ff-only) will change the working tree:\n")
        for s in chosen[:8]:
            body.append(
                f"  • {s.name}: {s.branch} ← {s.upstream} · {words.commits(s.behind)}, "
                f"{words.files(len(s.files))}\n",
                style=Style(color=p.text),
            )
            if s.kept:
                body.append(f"    {kept_note(s.kept)}\n", style=Style(color=p.med))
        if len(chosen) > 8:
            body.append(f"  {words.more(len(chosen) - 8)}\n", style=Style(color=p.muted))
        body.append(
            "\nNo merge commit, rebase, reset or push. Hooks are not run.\n",
            style=Style(color=p.muted),
        )

        def done(ok: bool | None) -> None:
            if ok:
                self.do_apply([s.path for s in chosen])
            else:
                self.notify("Sync cancelled – nothing changed.")

        self.app.push_screen(ConfirmDialog("Fast-forward", body, confirm_label="Catch up"), done)

    @work(thread=True, exclusive=True, group="sync-apply")
    def do_apply(self, paths: list[Path]) -> None:
        result = fast_forward(paths)
        deliver(self, self._applied, result, closed=self._report_applied)

    def _applied(self, result: SyncResult) -> None:
        self._report_applied(result)
        self.load(fetch=False)

    def _report_applied(self, result: SyncResult) -> None:
        """Catch-up result – announced even after the screen is closed."""
        msg = f"Caught up: {words.repos(len(result.updated))} ({words.commits(sum(n for _, n in result.updated))}). Nothing was pushed."
        for path, files in result.restored:
            msg += f"\n{path.name}: {restored_note(files)}"
        for path, reason in result.skipped[:5]:
            msg += f"\n! {path.name}: {reason}"
        self.notify(
            msg,
            title="Sync",
            timeout=12,
            severity="warning" if result.skipped else "information",
        )


__all__ = ["SyncScreen"]
