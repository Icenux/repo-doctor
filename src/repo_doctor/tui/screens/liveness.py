"""Ověření, jestli token z vybraného nálezu platí (#258): náhled, potvrzení, jeden dotaz.

Jen na výslovnou akci na kartě repa. Výchozí tlačítko dialogu je „Zrušit“; token je jen
v paměti (`liveness.Plan`) a do hlášek jde nanejvýš maskovaný.
"""

from __future__ import annotations

from typing import TYPE_CHECKING

from textual import on
from textual.app import ComposeResult
from textual.binding import Binding
from textual.containers import Horizontal, Vertical, VerticalScroll
from textual.screen import ModalScreen
from textual.widgets import Button, Static

from repo_doctor import liveness
from repo_doctor.i18n import _
from repo_doctor.models import Finding, RepoResult
from repo_doctor.tui.screens.dialogs import ConfirmDialog

if TYPE_CHECKING:
    from repo_doctor.tui.app import RepoDoctorApp


class RefusedDialog(ModalScreen[None]):
    """Ověření se odmítlo: jen vysvětlení a „Zavřít“ – žádné tlačítko pro odeslání."""

    BINDINGS = [Binding("escape", "close", _("zavřít"), key_display="esc")]
    AUTO_FOCUS = "#close"

    def __init__(self, body: str) -> None:
        super().__init__()
        self.body = body

    def compose(self) -> ComposeResult:
        with Vertical(classes="dialog", id="confirm") as box:
            box.border_title = " {title} ".format(title=_("Token se neověří"))
            with VerticalScroll(id="confirm-scroll"):
                yield Static(self.body, id="confirm-body")
            with Horizontal(classes="buttons"):
                yield Button(_("Zavřít"), id="close")
            yield Static(_("enter / esc zavřít"), classes="hint")

    @on(Button.Pressed, "#close")
    def _close(self) -> None:
        self.dismiss(None)

    def action_close(self) -> None:
        self.dismiss(None)


def start(app: RepoDoctorApp, repo: RepoResult | None, finding: Finding | None) -> None:
    """Náhled a potvrzení; po „Odeslat“ jeden dotaz v pozadí."""
    if repo is None or finding is None:
        app.notify(_("Vyber nález s tokenem."), severity="warning")
        return
    if app.offline:
        app.notify(
            _("Ověření tokenu potřebuje síť – vypni offline režim ({key}).").format(
                key=app.key("toggle_offline")
            ),
            severity="warning",
        )
        return
    try:
        plan = liveness.prepare(repo, finding, app.config, offline=False)
    except liveness.LivenessRefused as err:
        app.push_screen(RefusedDialog(str(err)))
        return
    path, check_id = repo.path, finding.check_id

    def chosen(ok: bool | None) -> None:
        if not ok:
            return
        app.notify(_("Ověřuji token na {host}…").format(host=plan.target.netloc))
        app.run_worker(_run(app, path, check_id, plan), group="liveness", exit_on_error=False)

    app.push_screen(
        ConfirmDialog(
            _("Ověřit token u {provider}").format(provider=plan.target.provider.label),
            liveness.preview(plan),
            confirm_label=_("Odeslat token"),
            danger=True,
        ),
        chosen,
    )


async def _run(app: RepoDoctorApp, path: str, check_id: str, plan: liveness.Plan) -> None:
    try:
        result = await liveness.verify(plan, app.config)
    except liveness.LivenessRefused as err:
        app.notify(str(err), severity="error")
        return
    repo = app.repo(path)
    if repo is not None:
        liveness.apply(repo, plan.finding_key, check_id, result)
        app._results_changed({path})
        app._refresh_views()
    text = _("Token {masked}: {verdict} – {reason}").format(
        masked=plan.masked, verdict=result.verdict.label, reason=result.reason
    )
    if result.verdict is liveness.Verdict.LIVE:
        text += " " + _("Rotuj ho hned.")
        app.notify(text, severity="error", timeout=15)
    elif result.verdict is liveness.Verdict.DEAD:
        text += " " + _("Nález zůstává – rotuj ho tak jako tak.")
        app.notify(text, timeout=12)
    else:
        app.notify(text, severity="warning", timeout=12)
