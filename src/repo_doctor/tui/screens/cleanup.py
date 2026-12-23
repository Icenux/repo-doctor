"""Cleanup: regenerable folders (node_modules, .venv, target…) and duplicate clones → trash.

Nothing is deleted without confirmation (default choice Cancel); permanent deletion only with a second
confirmation. Repos with uncommitted changes and whole duplicate clones require explicit
confirmation. The core (search, verification, trash) is in `repo_doctor.cleanup`.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import UTC, datetime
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
from repo_doctor.cleanup import (
    Candidate,
    CleanResult,
    apply_cleanup,
    duplicate_candidates,
    human,
    inspect_repo,
    is_inactive,
    mark_busy,
)
from repo_doctor.models import RepoResult
from repo_doctor.tui.bindings import bindings
from repo_doctor.tui.screens.base import BaseScreen, deliver
from repo_doctor.tui.screens.dialogs import ConfirmDialog
from repo_doctor.tui.util import home_path
from repo_doctor.tui.widgets.chrome import TopBar
from repo_doctor.tui.widgets.keybar import KeyBar

if TYPE_CHECKING:
    from repo_doctor.tui.app import RepoDoctorApp


@dataclass
class Item:
    candidate: Candidate
    repo_name: str
    inactive: bool
    dirty: int
    selected: bool = False

    @property
    def key(self) -> str:
        return str(self.candidate.path)

    @property
    def label(self) -> str:
        """`repo/node_modules` instead of a long absolute path; a whole clone as `~/…`."""
        c = self.candidate
        if c.kind == "clone" or c.path == c.repo:
            return home_path(str(c.path))
        try:
            return f"{self.repo_name}/{c.path.relative_to(c.repo)}"
        except ValueError:
            return home_path(str(c.path))


class CleanupScreen(BaseScreen):
    help_context = "cleanup"
    BINDINGS = [
        *BaseScreen.BINDINGS,
        *[b for b in bindings("cleanup") if b.id != "cleanup_apply"],
        # otherwise the table would swallow Enter (row selection)
        *[
            Binding(
                b.key, b.action, b.description, key_display=b.key_display, priority=True, id=b.id
            )
            for b in bindings("cleanup")
            if b.id == "cleanup_apply"
        ],
    ]

    def __init__(self) -> None:
        super().__init__()
        self.items: list[Item] = []
        self.loaded = False

    @property
    def rd(self) -> RepoDoctorApp:
        return self.app  # type: ignore[return-value]

    def compose(self) -> ComposeResult:
        yield TopBar()
        with Vertical(classes="page panel") as page:
            page.border_title = " disk cleanup "
            yield Static(id="cleanup-note", classes="page-header")
            table: DataTable[str | Text] = DataTable(id="cleanup", cursor_type="row")
            yield table
            yield Static(id="cleanup-summary")
        yield KeyBar(["cleanup_toggle", "cleanup_all", "cleanup_apply"])

    def on_mount(self) -> None:
        self._columns()
        p = self.rd.palette
        cfg = self.rd.config.cleanup
        self.query_one("#cleanup-note", Static).update(
            Text(
                "Folders ignored by git ({join}…) that can be recreated. Repos inactive for {inactive_days}+ days without changes are preselected. Trash is the default; permanent deletion (X) only after double confirmation. Nothing tracked by git is deleted.".format(
                    join=", ".join(cfg.dirs[:6]), inactive_days=cfg.inactive_days
                ),
                style=Style(color=p.muted),
            )
        )
        self.query_one(DataTable).focus()
        cached = self.rd.cleanup_cache
        if cached is not None:
            # the result is valid until the next scan, cleanup or manual reload (#285)
            self._loaded(cached)
        else:
            self.action_cleanup_refresh()

    def _columns(self) -> None:
        """Table header – visible right away, even while the sizes are still being computed (#285)."""
        table = self.query_one(DataTable)
        table.clear(columns=True)
        table.add_columns(" ", "repo", "folder", "size", "status")

    def action_cleanup_refresh(self) -> None:
        self.rd.cleanup_cache = None
        self.loaded = False
        self.items = []
        self.refresh_table()
        self._progress(0, len(self._repos()), "")
        self.load()

    def _repos(self) -> list[RepoResult]:
        return [r for r in self.rd.result.repos if not (r.untrusted_owner or r.hosting_only)]

    def _progress(self, done: int, total: int, name: str) -> None:
        """Progress of computing sizes: how many repos are done and which ones are being walked."""
        p = self.rd.palette
        text = f"Calculating sizes… {done}/{total}"
        if name:
            text += f" · {name}"
        self.query_one("#cleanup-summary", Static).update(Text(text, style=Style(color=p.muted)))

    @work(thread=True, exclusive=True, group="cleanup-load")
    def load(self) -> None:
        cfg = self.rd.config.cleanup
        items: list[Item] = []
        now = self.rd.now() or datetime.now(UTC)
        repos = self._repos()
        for i, repo in enumerate(repos):
            deliver(self, self._progress, i, len(repos), repo.name)
            path = Path(repo.path).expanduser()
            if not path.is_dir():
                continue
            info = inspect_repo(path, cfg.dirs)
            if info.error:
                continue
            inactive = is_inactive(info, cfg.inactive_days, now)
            for c in info.candidates:
                items.append(Item(c, repo.name, inactive, info.dirty))
        for c in duplicate_candidates(self.rd.result):
            items.append(Item(c, c.path.name, True, 0))
        mark_busy([i.candidate for i in items])
        for item in items:
            item.selected = (
                item.candidate.kind == "dir"
                and item.inactive
                and not item.dirty
                and not item.candidate.busy
            )
        items.sort(key=lambda i: (-i.candidate.size, i.key))
        # closed screen: at least the application remembers the result for the next visit
        deliver(self, self._loaded, items, closed=self._remember)

    def _remember(self, items: list[Item]) -> None:
        self.rd.cleanup_cache = items

    def _loaded(self, items: list[Item]) -> None:
        self.items, self.loaded = items, True
        self._remember(items)
        self.refresh_table()

    def refresh_table(self) -> None:
        p = self.rd.palette
        table = self.query_one(DataTable)
        row = table.cursor_row
        self._columns()
        for item in self.items:
            c = item.candidate
            mark = Text(
                "[x]" if item.selected else "[ ]",
                style=Style(color=p.ok if item.selected else p.muted),
            )
            if c.busy:
                state = Text("process running – not possible", style=Style(color=p.high))
            elif c.kind == "clone":
                state = Text("whole duplicate clone", style=Style(color=p.med))
            elif item.dirty:
                state = Text(f"~{item.dirty} uncommitted", style=Style(color=p.med))
            elif item.inactive:
                state = Text("inactive", style=Style(color=p.ok))
            else:
                state = Text("active", style=Style(color=p.muted))
            table.add_row(
                mark,
                item.repo_name,
                home_path(str(c.path)) if c.kind == "clone" else c.rel,
                Text(human(c.size), justify="right"),
                state,
                key=item.key,
            )
        if not self.items and self.loaded:
            table.add_row("", Text("nothing to clean up", style=Style(color=p.muted)), "", "", "")
        if table.row_count:
            table.move_cursor(row=min(row, table.row_count - 1))
        if self.loaded:
            self._summary()

    def _summary(self) -> None:
        p = self.rd.palette
        chosen = self.chosen()
        total = sum(i.candidate.size for i in chosen)
        t = Text(
            f"selected {len(chosen)} · frees {human(total)}",
            style=Style(color=p.text),
        )
        t.append(
            f"   (all together {human(sum(i.candidate.size for i in self.items))})",
            style=Style(color=p.muted),
        )
        self.query_one("#cleanup-summary", Static).update(t)

    def chosen(self) -> list[Item]:
        return [i for i in self.items if i.selected and not i.candidate.busy]

    def _current(self) -> Item | None:
        table = self.query_one(DataTable)
        if not self.items or table.row_count == 0:
            return None
        return self.items[min(table.cursor_row, len(self.items) - 1)]

    # ------------------------------------------------------------------ akce
    def action_cleanup_toggle(self) -> None:
        item = self._current()
        if item is None:
            return
        if item.candidate.busy:
            self.notify(
                "A process is running in this folder – it cannot be deleted.", severity="warning"
            )
            return
        item.selected = not item.selected
        self.refresh_table()

    def action_cleanup_all(self) -> None:
        free = [i for i in self.items if not i.candidate.busy]
        target = not all(i.selected for i in free)
        for i in free:
            i.selected = target
        self.refresh_table()

    def _confirm_body(self, chosen: list[Item], *, permanent: bool) -> Text:
        p = self.rd.palette
        body = Text()
        total = sum(i.candidate.size for i in chosen)
        verb = "deletes permanently" if permanent else "moves to trash"
        if permanent:
            body.append(
                "\nPermanent deletion cannot be undone.\n", style=Style(color=p.high, bold=True)
            )
        body.append(f"\nrepo-doctor {verb} {words.items(len(chosen))} ({human(total)}):\n")
        shown = 5
        for i in chosen[:shown]:
            body.append(f"  • {i.label}  {human(i.candidate.size)}\n", style=Style(color=p.text))
        if len(chosen) > shown:
            body.append(f"  {words.more(len(chosen) - shown)}\n", style=Style(color=p.muted))
        dirty = sorted({i.repo_name for i in chosen if i.dirty})
        if dirty:
            body.append(
                "\nRepos with uncommitted changes: {join}. Only folders ignored by git are deleted, changes stay.\n".format(
                    join=", ".join(dirty)
                ),
                style=Style(color=p.med),
            )
        clones = [i for i in chosen if i.candidate.kind == "clone"]
        if clones:
            body.append(
                f"\n{len(clones)}× whole duplicate clone. Right before deletion it is checked again for changes, unpushed commits, stashes and own ignored files (.env).\n",
                style=Style(color=p.med),
            )
        return body

    def action_cleanup_apply(self) -> None:
        chosen = self.chosen()
        if not chosen:
            self.notify("Nothing is selected.", severity="warning")
            return

        def done(ok: bool | None) -> None:
            if ok:
                self.do_apply(chosen, False)
            else:
                self.notify("Cleanup cancelled – nothing changed.")

        self.app.push_screen(
            ConfirmDialog(
                "Move to trash",
                self._confirm_body(chosen, permanent=False),
                confirm_label="To trash",
            ),
            done,
        )

    def action_cleanup_permanent(self) -> None:
        chosen = self.chosen()
        if not chosen:
            self.notify("Nothing is selected.", severity="warning")
            return

        def second(ok: bool | None) -> None:
            if ok:
                self.do_apply(chosen, True)
            else:
                self.notify("Cleanup cancelled – nothing changed.")

        def first(ok: bool | None) -> None:
            if not ok:
                self.notify("Cleanup cancelled – nothing changed.")
                return
            self.app.push_screen(
                ConfirmDialog(
                    "Really delete permanently?",
                    Text(
                        f"\nFinal confirmation: {words.items(len(chosen))} will be deleted without the trash.\n"
                    ),
                    confirm_label="Delete permanently",
                    danger=True,
                ),
                second,
            )

        self.app.push_screen(
            ConfirmDialog(
                "Delete permanently",
                self._confirm_body(chosen, permanent=True),
                confirm_label="Continue",
                danger=True,
            ),
            first,
        )

    @work(thread=True, exclusive=True, group="cleanup-apply")
    def do_apply(self, chosen: list[Item], permanent: bool) -> None:
        result = apply_cleanup([i.candidate for i in chosen], permanent=permanent)
        deliver(self, self._applied, result, permanent, closed=self._applied_closed)

    def _applied_closed(self, result: CleanResult, permanent: bool) -> None:
        self.rd.cleanup_cache = (
            None  # the folders were deleted in the meantime – compute again next time
        )
        self._report_applied(result, permanent)

    def _applied(self, result: CleanResult, permanent: bool) -> None:
        self._report_applied(result, permanent)
        removed = {str(p) for p, _ in result.removed}
        self.items = [i for i in self.items if i.key not in removed]
        self._remember(self.items)
        self.refresh_table()

    def _report_applied(self, result: CleanResult, permanent: bool) -> None:
        """Cleanup result – announced even after the screen is closed."""
        where = "Permanently deleted" if permanent else "Moved to trash"
        msg = f"{where}: {words.items(len(result.removed))}, freed {human(result.freed)}."
        for path, reason in result.skipped[:5]:
            msg += f"\n! {home_path(str(path))}: {reason}"
        self.notify(
            msg,
            title="Cleanup done",
            timeout=12,
            severity="warning" if result.skipped else "information",
        )


__all__ = ["CleanupScreen"]
