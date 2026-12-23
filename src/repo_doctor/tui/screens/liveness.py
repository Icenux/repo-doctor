"""Checking whether the token from the selected finding is valid (#258): preview, confirmation, one request.

Only on an explicit action on the repo card. The dialog's default button is "Cancel"; the token is only
in memory (`liveness.Plan`) and goes into messages at most masked.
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
from repo_doctor.models import Finding, RepoResult
from repo_doctor.tui.screens.dialogs import ConfirmDialog

if TYPE_CHECKING:
    from repo_doctor.tui.app import RepoDoctorApp


class RefusedDialog(ModalScreen[None]):
    """The check was refused: only an explanation and "Close" – no button for sending."""

    BINDINGS = [Binding("escape", "close", "close", key_display="esc")]
    AUTO_FOCUS = "#close"

    def __init__(self, body: str) -> None:
        super().__init__()
        self.body = body

    def compose(self) -> ComposeResult:
        with Vertical(classes="dialog", id="confirm") as box:
            box.border_title = " {title} ".format(title="Token will not be verified")
            with VerticalScroll(id="confirm-scroll"):
                yield Static(self.body, id="confirm-body")
            with Horizontal(classes="buttons"):
                yield Button("Close", id="close")
            yield Static("enter / esc close", classes="hint")

    @on(Button.Pressed, "#close")
    def _close(self) -> None:
        self.dismiss(None)

    def action_close(self) -> None:
        self.dismiss(None)


def start(app: RepoDoctorApp, repo: RepoResult | None, finding: Finding | None) -> None:
    """Preview and confirmation; after "Send" one request in the background."""
    if repo is None or finding is None:
        app.notify("Select a finding with a token.", severity="warning")
        return
    if app.offline:
        app.notify(
            "Checking the token needs the network – turn off offline mode ({key}).".format(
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
        app.notify(f"Verifying the token at {plan.target.netloc}…")
        app.run_worker(_run(app, path, check_id, plan), group="liveness", exit_on_error=False)

    app.push_screen(
        ConfirmDialog(
            f"Verify token with {plan.target.provider.label}",
            liveness.preview(plan),
            confirm_label="Send token",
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
    text = f"Token {plan.masked}: {result.verdict.label} – {result.reason}"
    if result.verdict is liveness.Verdict.LIVE:
        text += " " + "Rotate it now."
        app.notify(text, severity="error", timeout=15)
    elif result.verdict is liveness.Verdict.DEAD:
        text += " " + "The finding stays – rotate the token anyway."
        app.notify(text, timeout=12)
    else:
        app.notify(text, severity="warning", timeout=12)
