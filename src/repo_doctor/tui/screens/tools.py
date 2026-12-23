"""Tools: optional programs (gitleaks, clipboard, browser, notifications) and the keyring.

Shows the state and origin (system / downloaded by repo-doctor), installs missing ones, updates
downloaded binaries to the pinned version and removes downloaded ones. System packages are managed by the
package manager – repo-doctor only installs them (visibly via sudo), it does not uninstall them.
"""

from __future__ import annotations

import contextlib
from typing import TYPE_CHECKING, Any

from rich.style import Style
from rich.text import Text
from textual import work
from textual.app import ComposeResult, SuspendNotSupported
from textual.containers import Vertical
from textual.widgets import DataTable, Static

from repo_doctor.tui.bindings import bindings
from repo_doctor.tui.screens.base import BaseScreen, deliver, notify_from_thread
from repo_doctor.tui.screens.dialogs import ConfirmDialog
from repo_doctor.tui.suspend import suspended
from repo_doctor.tui.util import home_path
from repo_doctor.tui.widgets.chrome import TopBar
from repo_doctor.tui.widgets.keybar import KeyBar

if TYPE_CHECKING:
    from repo_doctor.tools import Tool, ToolStatus
    from repo_doctor.tui.app import RepoDoctorApp


class ToolsScreen(BaseScreen):
    help_context = "tools"
    BINDINGS = [*BaseScreen.BINDINGS, *bindings("tools")]

    def __init__(self) -> None:
        super().__init__()
        self.statuses: list[ToolStatus] = []

    @property
    def rd(self) -> RepoDoctorApp:
        return self.app  # type: ignore[return-value]

    def compose(self) -> ComposeResult:
        yield TopBar()
        with Vertical(classes="page panel") as page:
            page.border_title = " tools "
            yield Static(id="tools-note", classes="page-header")
            yield DataTable(id="tools", cursor_type="row")
            yield Static(id="tools-keyring", classes="page-header")
        yield KeyBar(
            [
                "tools_install",
                "tools_install_all",
                "tools_update",
                "tools_remove",
            ]
        )

    def on_mount(self) -> None:
        p = self.rd.palette
        self.query_one("#tools-note", Static).update(
            Text(
                "Optional – repo-doctor works without them, with them it can do more. Uninstall system packages with the package manager.",
                style=Style(color=p.muted),
            )
        )
        table = self.query_one(DataTable)
        table.add_columns("", "tool", "purpose", "source", "path")
        table.focus()
        self.refresh_tools()

    @work(thread=True, exclusive=True, group="tools-status")
    def refresh_tools(self) -> None:
        backend = self.rd.tools_backend
        statuses = backend.status()
        keyring = backend.keyring_status()
        deliver(self, self._show, statuses, keyring)

    def _show(self, statuses: list[ToolStatus], keyring: tuple[bool, str]) -> None:
        p = self.rd.palette
        self.statuses = statuses
        table = self.query_one(DataTable)
        row = table.cursor_row
        table.clear()
        for st in statuses:
            if not st.installed:
                mark = Text("✗", style=Style(color=p.high))
            elif st.outdated:
                mark = Text("↑", style=Style(color=p.med))
            else:
                mark = Text("✓", style=Style(color=p.ok))
            source = st.source
            if st.outdated and st.tool.download is not None:
                source += f" → {st.tool.download.version}"
            table.add_row(
                mark,
                st.tool.id,
                st.tool.purpose,
                source,
                home_path(st.path) if st.path else "—",
                key=st.tool.id,
            )
        if statuses:
            table.move_cursor(row=min(row, len(statuses) - 1))
        ok, detail = keyring
        self.query_one("#tools-keyring", Static).update(
            Text(
                "{v} keyring · {detail}".format(v="✓" if ok else "✗", detail=detail)
                + (
                    ""
                    if ok
                    else "\nThe keyring is not installed by repo-doctor – Secret Service must run in your session."
                ),
                style=Style(color=p.ok if ok else p.muted),
            )
        )

    def _selected(self) -> ToolStatus | None:
        table = self.query_one(DataTable)
        if not self.statuses or table.row_count == 0:
            return None
        return self.statuses[min(table.cursor_row, len(self.statuses) - 1)]

    # ------------------------------------------------------------------ instalace
    def action_tools_install(self) -> None:
        st = self._selected()
        if st is None:
            return
        if st.installed:
            self.notify(f"{st.tool.id} is already installed.", severity="warning")
            return
        self.prepare_install(st.tool)

    def action_tools_install_all(self) -> None:
        self.prepare_install(None)

    @work(thread=True, exclusive=True, group="tools-plan")
    def prepare_install(self, only: Tool | None) -> None:
        backend = self.rd.tools_backend
        missing = [only] if only is not None else backend.missing()
        if not missing:
            notify_from_thread(self, "All optional tools are installed.")
            return
        plan = backend.plan(missing, backend.detect_manager())
        deliver(self, self._confirm, plan, "Install tools", "Install")

    def action_tools_update(self) -> None:
        backend = self.rd.tools_backend
        outdated = backend.outdated()
        if not outdated:
            self.notify(
                "Downloaded tools are up to date. System ones are updated by the package manager."
            )
            return
        self._confirm(backend.update_plan(outdated), "Update tools", "Update")

    def _confirm(self, plan: Any, title: str, label: str) -> None:
        lines = self.rd.tools_backend.describe(plan)
        if not plan.command and not plan.downloads:
            self.notify("\n".join(lines), severity="warning", timeout=15)
            return
        body = Text("\n" + "\n".join(lines) + "\n")
        if plan.command:
            body.append(
                "\nThe TUI pauses for a moment and the package manager asks for your password (sudo) and confirmation in the terminal.\n"
            )

        def done(ok: bool | None) -> None:
            if not ok:
                return
            if plan.downloads:
                self.download(plan)
            else:
                self._run_command(plan)

        self.app.push_screen(ConfirmDialog(title, body, confirm_label=label), done)

    @work(thread=True, exclusive=True, group="tools-download")
    def download(self, plan: Any) -> None:
        backend = self.rd.tools_backend
        for d in plan.downloads:
            try:
                path = backend.install_download(d)
            except backend.ToolsError as err:
                notify_from_thread(self, str(err), severity="error", timeout=15)
                self.refresh_tools()
                return
            notify_from_thread(
                self,
                f"{d.name} {d.version} installed to {path}.",
            )
        deliver(self, self._run_command, plan)

    def _run_command(self, plan: Any) -> None:
        backend = self.rd.tools_backend
        if plan.command:
            try:
                with suspended(self.app):
                    print(f"\n$ {' '.join(plan.command)}", flush=True)
                    code = backend.run_command(plan)
                    with contextlib.suppress(EOFError, OSError):
                        input("\nPress Enter to return to repo-doctor…")
            except backend.ToolsError as err:
                self.notify(str(err), severity="error", timeout=15)
            except SuspendNotSupported:
                self.notify(
                    "The terminal cannot be suspended – run manually: {join}".format(
                        join=" ".join(plan.command)
                    ),
                    severity="warning",
                    timeout=20,
                )
            else:
                if code == 0:
                    self.notify("The tools are installed.")
                else:
                    self.notify(
                        f"The package manager exited with code {code}.",
                        severity="error",
                        timeout=15,
                    )
        self.refresh_tools()

    # ------------------------------------------------------------------ removal
    def action_tools_remove(self) -> None:
        st = self._selected()
        if st is None:
            return
        if not st.installed:
            self.notify(f"{st.tool.id} is not installed.", severity="warning")
            return
        if not st.downloaded:
            self.notify(
                f"{st.tool.id} comes from the system – uninstall it with the package manager.",
                severity="warning",
            )
            return
        body = Text(
            "\nDelete {id} ({home_path})?\n".format(
                id=st.tool.id, home_path=home_path(st.path or "")
            )
        )
        body.append("Checks that use it will then run without it.\n")

        def done(ok: bool | None) -> None:
            if not ok:
                return
            backend = self.rd.tools_backend
            try:
                backend.remove_download(st.tool)
            except backend.ToolsError as err:
                self.notify(str(err), severity="error", timeout=15)
            else:
                self.notify(f"{st.tool.id} removed.")
            self.refresh_tools()

        self.app.push_screen(
            ConfirmDialog("Remove tool", body, confirm_label="Remove", danger=True), done
        )
