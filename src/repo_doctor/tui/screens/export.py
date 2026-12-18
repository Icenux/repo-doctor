"""Export reportu (md / json / html)."""

from __future__ import annotations

from typing import TYPE_CHECKING

from rich.style import Style
from rich.text import Text
from textual import on
from textual.app import ComposeResult
from textual.containers import Vertical
from textual.widgets import Button, Input, Label, RadioButton, RadioSet, Static

from repo_doctor.i18n import _
from repo_doctor.paths import expand_path
from repo_doctor.reports import FORMATS, ReportFormat, render
from repo_doctor.tui.bindings import bindings
from repo_doctor.tui.screens.base import BaseScreen
from repo_doctor.tui.screens.dialogs import ConfirmDialog
from repo_doctor.tui.widgets.chrome import TopBar
from repo_doctor.tui.widgets.keybar import KeyBar

if TYPE_CHECKING:
    from repo_doctor.tui.app import RepoDoctorApp

LABELS = {
    "md": _("Markdown (.md) – do issue nebo poznámek"),
    "json": _("JSON (.json) – stabilní schéma pro skripty"),
    "html": _("HTML (.html) – samostatná stránka s filtry"),
}


class ExportScreen(BaseScreen):
    help_context = "export"
    BINDINGS = [*BaseScreen.BINDINGS, *bindings("export")]

    def __init__(self) -> None:
        super().__init__()
        self.fmt: ReportFormat = "md"
        self._auto_path = True

    @property
    def rd(self) -> RepoDoctorApp:
        return self.app  # type: ignore[return-value]

    def _default_path(self) -> str:
        return f"~/repo-doctor-report-{self.rd.now():%Y-%m-%d}.{self.fmt}"

    def compose(self) -> ComposeResult:
        yield TopBar()
        with Vertical(classes="page panel form") as page:
            page.border_title = _(" export reportu ")
            yield Label(_("Formát"))
            with RadioSet(id="format"):
                for fmt in FORMATS:
                    yield RadioButton(LABELS[fmt], value=fmt == "md", name=fmt)
            yield Label(_("Cesta"))
            yield Input(compact=True, id="path")
            yield Static(_("Tajemství jsou v reportu vždy maskovaná."), classes="hint")
            yield Button(_("Exportovat"), id="do-export", variant="primary")
            yield Static(id="export-result")
        yield KeyBar(["export"])

    def on_mount(self) -> None:
        self.query_one("#path", Input).value = self._default_path()
        self.query_one(RadioSet).focus()

    @on(RadioSet.Changed)
    def _format(self, event: RadioSet.Changed) -> None:
        name = event.pressed.name or "md"
        self.fmt = name  # type: ignore[assignment]
        if self._auto_path:
            self.query_one("#path", Input).value = self._default_path()

    @on(Input.Changed, "#path")
    def _path_edited(self, event: Input.Changed) -> None:
        self._auto_path = event.value == self._default_path()

    @on(Input.Submitted, "#path")
    @on(Button.Pressed, "#do-export")
    def _submit(self) -> None:
        self.action_export()

    def action_export(self) -> None:
        raw = self.query_one("#path", Input).value.strip()
        target = expand_path(raw) if raw else None
        if target is not None and target.is_file():

            def done(ok: bool | None) -> None:
                if ok:
                    self._export()

            self.app.push_screen(
                ConfirmDialog(
                    _("Přepsat soubor"),
                    _("\nSoubor {target} už existuje. Přepsat?\n").format(target=target),
                    confirm_label=_("Přepsat"),
                ),
                done,
            )
            return
        self._export()

    def _export(self) -> None:
        p = self.rd.palette
        raw = self.query_one("#path", Input).value.strip()
        out = self.query_one("#export-result", Static)
        if not raw:
            out.update(Text(_("Zadej cestu."), style=Style(color=p.high)))
            return
        target = expand_path(raw)
        if target.is_dir():
            target = target / f"repo-doctor-report.{self.fmt}"
        if not self.rd.result.repos:
            out.update(
                Text(
                    _("Zatím nejsou žádné výsledky – nejdřív spusť sken ({key}).").format(
                        key=self.rd.key("scan_all")
                    ),
                    style=Style(color=p.med),
                )
            )
            return
        try:
            text = render(
                self.rd.result, self.fmt, no_pulse_days=self.rd.config.limits.no_pulse_days
            )
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(text, "utf-8")
        except OSError as err:
            out.update(
                Text(
                    _("Nelze zapsat {target}: {strerror}").format(
                        target=target, strerror=err.strerror
                    ),
                    style=Style(color=p.high),
                )
            )
            return
        out.update(Text(_("✓ Uloženo: {target}").format(target=target), style=Style(color=p.ok)))
        # hotovo: fokus pryč z pole cesty, jinak by číslice záložek (4 Nastavení…) psaly do
        # cesty a obrazovka by se nepřepnula (#285)
        self.query_one(RadioSet).focus()
        self.notify(_("Report uložen: {target}").format(target=target))
