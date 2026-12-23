"""Hostings: connected GitHub, Gitea/Forgejo and GitLab accounts. The token is never shown."""

from __future__ import annotations

from typing import TYPE_CHECKING

import httpx
from rich.style import Style
from rich.text import Text
from textual import work
from textual.app import ComposeResult
from textual.containers import Vertical
from textual.widgets import DataTable, Static

from repo_doctor import netpolicy, words
from repo_doctor.config import ConfigError, ForgeConfig
from repo_doctor.forges import HTTP_NOTE, build_forge, insecure_reason
from repo_doctor.forges.base import ConnectionReport
from repo_doctor.forges.tokens import (
    TokenError,
    delete_from_keyring,
    delete_token_file,
    resolve_token,
    store_forge_token,
)
from repo_doctor.masking import redact
from repo_doctor.sshhelp import forge_ssh_warning
from repo_doctor.tui.bindings import bindings
from repo_doctor.tui.screens.base import BaseScreen
from repo_doctor.tui.screens.dialogs import ConfirmDialog
from repo_doctor.tui.screens.forms import ForgeDialog, ForgeFormResult
from repo_doctor.tui.widgets.chrome import TopBar
from repo_doctor.tui.widgets.keybar import KeyBar
from repo_doctor.words import plural

if TYPE_CHECKING:
    from repo_doctor.tui.app import RepoDoctorApp

SOURCE_LABELS = {
    "keyring": "keyring",
    "file": "file",
    "env": "variable",
    "cmd": "command",
    "none": "no token",
}


async def test_forge(
    config: ForgeConfig,
    transport: httpx.AsyncBaseTransport | None = None,
    settings_key: str | None = None,
) -> ConnectionReport:
    """Tests the connection (the token is resolved in a thread because it may run a command)."""
    import asyncio

    if reason := insecure_reason(config, settings_key):
        return ConnectionReport(False, error=reason)
    try:
        token = await asyncio.to_thread(resolve_token, config)
    except TokenError as err:
        return ConnectionReport(False, error=f"token: {err}")
    try:
        forge = build_forge(
            config, token=token.reveal() if token else None, ttl=0, transport=transport
        )
    except OSError as err:
        return ConnectionReport(False, error=f"TLS: {err}")
    try:
        report = await forge.test_connection()
        if report.ok and (ssh := await forge_ssh_warning(forge, config)):
            report.warnings.append(ssh)
        return report
    finally:
        await forge.client.aclose()


class ForgesScreen(BaseScreen):
    help_context = "forges"
    BINDINGS = [*BaseScreen.BINDINGS, *bindings("forges")]

    def __init__(self) -> None:
        super().__init__()
        self.reports: dict[str, ConnectionReport | None] = {}

    @property
    def rd(self) -> RepoDoctorApp:
        return self.app  # type: ignore[return-value]

    def compose(self) -> ComposeResult:
        yield TopBar()
        with Vertical(classes="page panel") as page:
            page.border_title = " hostings "
            yield Static(id="forges-note", classes="page-header")
            yield DataTable(id="forges", cursor_type="row")
            yield Static(id="forge-detail", classes="page-header")
        yield KeyBar(["forge_add", "forge_edit", "forge_delete", "forge_test"])

    def on_mount(self) -> None:
        self.refresh_table()
        self.query_one(DataTable).focus()

    def on_config_changed(self) -> None:
        self.refresh_table()

    def refresh_table(self) -> None:
        p = self.rd.palette
        note = Text(
            "Connecting is optional. The scan only reads from the host; only a PR/MR and a merge from Publishing fixes write to it, after your confirmation.",
            style=Style(color=p.muted),
        )
        self.query_one("#forges-note", Static).update(note)
        table = self.query_one(DataTable)
        row = table.cursor_row
        table.clear(columns=True)
        table.add_columns("name", "connection", "type", "TLS", "token", "URL", "user / org")
        for i, f in enumerate(self.rd.config.forges):
            tls = Text("verified", style=Style(color=p.ok))
            if f.ca_bundle:
                tls = Text("custom CA", style=Style(color=p.ok))
            elif not f.verify_tls:
                tls = Text("⚠ off", style=Style(color=p.high))
            if netpolicy.is_http(f.base_url):
                tls = (
                    Text("⚠ http (allowed)", style=Style(color=p.med))
                    if insecure_reason(f) is None
                    else Text("✗ http", style=Style(color=p.high))
                )
            rep = self.reports.get(f.name, None)
            if f.name in self.reports and rep is None:
                status = Text("testing…", style=Style(color=p.muted))
            elif rep is None:
                status = self._scan_status(f.name)
            elif rep.ok:
                status = Text(
                    "✓ {v} · {repos}".format(
                        v=rep.user or "", repos=words.repos(rep.repo_count or 0)
                    ),
                    style=Style(color=p.ok),
                )
            else:
                status = Text("✗ error", style=Style(color=p.high))
            if issues := self.rd.result.hosting_issues.get(f.name):
                status.append(
                    " · ⚠ {count} {word} during the scan".format(
                        count=len(issues),
                        word=plural(len(issues), "problem", "problems"),
                    ),
                    style=Style(color=p.high),
                )
            table.add_row(
                f.name,
                status,
                f.type,
                tls,
                SOURCE_LABELS.get(f.token_source or "none", "?")
                + (f" ({f.token_env})" if f.token_env else ""),
                f.base_url,
                " / ".join(x for x in (f.user, f.org) if x) or "—",
                key=str(i),
            )
        if not self.rd.config.forges:
            table.add_row(
                "—",
                Text("no hosting – n adds one (optional)", style=Style(color=p.muted)),
                "",
                "",
                "",
                "",
                "",
            )
        if table.row_count:
            table.move_cursor(row=min(row, table.row_count - 1))
        self._detail()

    def _scan_status(self, name: str) -> Text:
        """Hosting state from the last scan (#285), until the user tests it (T).

        The scan read from the hosting when it loaded API data for some repo (default branch),
        or downloaded a hosting-only repo from its repo list."""
        p = self.rd.palette
        result = self.rd.result
        when = result.finished_at
        read = sum(
            1
            for r in result.repos
            if r.forge == name and (r.hosting_only or "default_branch" in r.forge_info)
        )
        if when is None or result.offline or (not read and name not in result.hosting_issues):
            return Text("not tested (T)", style=Style(color=p.dim))
        at = f"{when.astimezone():%Y-%m-%d %H:%M}"
        if not read:
            return Text(f"✗ scan {at}", style=Style(color=p.high))
        return Text(
            f"✓ scan {at} · {words.repos(read)}",
            style=Style(color=p.ok),
        )

    def _detail(self) -> None:
        p = self.rd.palette
        idx = self._index()
        text = Text()
        if idx is not None:
            f = self.rd.config.forges[idx]
            if netpolicy.is_http(f.base_url):
                reason = insecure_reason(f, self.rd.key("screen_settings"))
                text.append(
                    f"! {HTTP_NOTE}\n" if reason is None else f"✗ {reason}\n",
                    style=Style(color=p.med if reason is None else p.high),
                )
            rep = self.reports.get(f.name)
            if rep is not None:
                if rep.error:
                    text.append(f"✗ {redact(rep.error)}\n", style=Style(color=p.high))
                if rep.scopes:
                    text.append(f"scopes: {', '.join(rep.scopes)}\n", style=Style(color=p.muted))
                for w in rep.warnings:
                    text.append(f"! {w}\n", style=Style(color=p.med))
            issues = self.rd.result.hosting_issues.get(f.name, [])
            if issues:
                text.append("Problems from the last scan:\n", style=Style(color=p.high, bold=True))
                for issue in issues:
                    text.append(f"✗ {issue}\n", style=Style(color=p.high))
        self.query_one("#forge-detail", Static).update(text)

    def on_data_table_row_highlighted(self) -> None:
        self._detail()

    def _index(self) -> int | None:
        table = self.query_one(DataTable)
        if not self.rd.config.forges or table.row_count == 0:
            return None
        return min(table.cursor_row, len(self.rd.config.forges) - 1)

    def _saved(self, result: ForgeFormResult, index: int | None) -> None:
        notice: str | None = None
        if result.token:
            try:
                notice = store_forge_token(result.config, result.token)
            except TokenError as err:
                self.notify(str(err), severity="error", timeout=10)
        try:
            if result.allow_http_host:  # confirmed in the dialog (#68), same as in the wizard
                current = list(self.rd.store.config.allow_http_hosts)
                if result.allow_http_host not in current:
                    self.rd.store.set_top("allow_http_hosts", [*current, result.allow_http_host])
            config = self.rd.store.upsert_forge(result.config, index)
        except ConfigError as err:
            self.notify(str(err), severity="error", timeout=10)
            return
        if notice:
            self.notify(notice, severity="warning", timeout=10)
        self.reports.pop(result.config.name, None)
        self.rd.config_changed(config)
        self.notify(f"Hosting {result.config.name} saved. T tests the connection.")

    def action_forge_add(self) -> None:
        names = {f.name for f in self.rd.config.forges}

        def done(result: ForgeFormResult | None) -> None:
            if result is not None:
                self._saved(result, None)

        self.app.push_screen(ForgeDialog(None, names, offer_http_allow=True), done)

    def action_forge_edit(self) -> None:
        idx = self._index()
        if idx is None:
            return
        names = {f.name for f in self.rd.config.forges}

        def done(result: ForgeFormResult | None) -> None:
            if result is not None:
                self._saved(result, idx)

        self.app.push_screen(
            ForgeDialog(self.rd.config.forges[idx], names, offer_http_allow=True), done
        )

    def action_forge_delete(self) -> None:
        idx = self._index()
        if idx is None:
            return
        forge = self.rd.config.forges[idx]

        def done(ok: bool | None) -> None:
            if not ok:
                return
            try:
                config = self.rd.store.remove_forge(idx)
            except ConfigError as err:
                self.notify(str(err), severity="error")
                return
            if forge.token_source == "keyring":
                delete_from_keyring(forge.name)
            elif forge.token_source == "file":
                delete_token_file(forge.name)
            self.rd.config_changed(config)
            self.notify(f"Hosting {forge.name} removed.")

        extra = {
            "keyring": "\nThe token in the system keyring is deleted too.",
            "file": "\nThe token file is deleted as well.",
        }.get(forge.token_source or "", "")
        self.app.push_screen(
            ConfirmDialog(
                "Remove hosting",
                f"\nRemove hosting {forge.name} ({forge.type})?\nNothing changes on the hosting.{extra}\n",
                confirm_label="Remove",
                danger=True,
            ),
            done,
        )

    def action_forge_test(self) -> None:
        idx = self._index()
        if idx is None:
            return
        forge = self.rd.config.forges[idx]
        self.reports[forge.name] = None
        self.refresh_table()
        self.run_test(forge)

    @work(exclusive=False, group="forge-test")
    async def run_test(self, forge: ForgeConfig) -> None:
        report = await test_forge(forge, self.rd.forge_transport, self.rd.key("screen_settings"))
        self.reports[forge.name] = report
        self.refresh_table()
        if report.ok:
            self.notify(
                f"{forge.name}: connected as {report.user}, sees {words.repositories(report.repo_count or 0)}."
            )
            for w in report.warnings:
                if w.startswith("SSH: "):
                    self.notify(f"{forge.name}: {w}", severity="warning", timeout=15)
        else:
            self.notify(
                f"{forge.name}: {redact(report.error or 'error')}", severity="error", timeout=10
            )
