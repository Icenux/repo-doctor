"""Modální dialogy. Potvrzovací dialog má vždy výchozí volbu „Zrušit“."""

from __future__ import annotations

from rich.text import Text
from textual import on
from textual.app import ComposeResult
from textual.binding import Binding
from textual.containers import Horizontal, Vertical, VerticalScroll
from textual.screen import ModalScreen
from textual.widgets import Button, Input, Label, Static

from repo_doctor.i18n import _
from repo_doctor.keymap import BY_ID, key_label
from repo_doctor.tui.bindings import bindings


class ConfirmDialog(ModalScreen[bool]):
    """Ano/ne dialog. Esc i výchozí tlačítko = Zrušit."""

    BINDINGS = [
        Binding("escape", "cancel", _("zrušit"), key_display="esc"),
        Binding("left,h", "button('cancel')", show=False),
        Binding("right,l", "button('ok')", show=False),
    ]

    def __init__(
        self,
        title: str,
        body: str | Text,
        *,
        confirm_label: str = _("Potvrdit"),
        danger: bool = False,
    ) -> None:
        super().__init__()
        self.title_text = title
        self.body = body
        self.confirm_label = confirm_label
        self.danger = danger

    def compose(self) -> ComposeResult:
        with Vertical(classes="dialog", id="confirm") as box:
            box.border_title = f" {self.title_text} "
            with VerticalScroll(id="confirm-scroll"):
                yield Static(self.body, id="confirm-body")  # dlouhý seznam se posouvá
            with Horizontal(classes="buttons"):
                yield Button(_("Zrušit"), id="cancel")
                yield Button(
                    self.confirm_label, id="ok", variant="error" if self.danger else "primary"
                )
            yield Static(_("tab přepnout · enter = zvolené tlačítko · esc zrušit"), classes="hint")

    def on_mount(self) -> None:
        self.query_one("#cancel", Button).focus()

    @on(Button.Pressed, "#ok")
    def _ok(self) -> None:
        self.dismiss(True)

    @on(Button.Pressed, "#cancel")
    def _cancel(self) -> None:
        self.dismiss(False)

    def action_cancel(self) -> None:
        self.dismiss(False)

    def action_button(self, button_id: str) -> None:
        """Šipky a h/l přepínají mezi tlačítky (vlevo Zrušit, vpravo potvrzení)."""
        self.query_one(f"#{button_id}", Button).focus()


class InputDialog(ModalScreen[str | None]):
    """Dotaz na text (např. důvod pro allowlist). Prázdná hodnota se nepřijme."""

    BINDINGS = [Binding("escape", "cancel", _("zrušit"), key_display="esc")]

    def __init__(
        self,
        title: str,
        prompt: str,
        *,
        placeholder: str = "",
        value: str = "",
        confirm_label: str = _("Uložit"),
    ) -> None:
        super().__init__()
        self.title_text = title
        self.prompt = prompt
        self.placeholder = placeholder
        self.value = value
        self.confirm_label = confirm_label

    def compose(self) -> ComposeResult:
        with Vertical(classes="dialog") as box:
            box.border_title = f" {self.title_text} "
            yield Label(self.prompt)
            yield Input(compact=True, value=self.value, placeholder=self.placeholder, id="value")
            yield Static("", classes="error", id="error")
            with Horizontal(classes="buttons"):
                yield Button(_("Zrušit"), id="cancel")
                yield Button(self.confirm_label, id="ok", variant="primary")
            yield Static(_("enter uložit · esc zrušit"), classes="hint")

    def on_mount(self) -> None:
        self.query_one(Input).focus()

    def _submit(self) -> None:
        value = self.query_one(Input).value.strip()
        if not value:
            self.query_one("#error", Static).update(_("Vyplň hodnotu."))
            return
        self.dismiss(value)

    @on(Input.Submitted)
    def _submitted(self) -> None:
        self._submit()

    @on(Button.Pressed, "#ok")
    def _ok(self) -> None:
        self._submit()

    @on(Button.Pressed, "#cancel")
    def _cancel(self) -> None:
        self.dismiss(None)

    def action_cancel(self) -> None:
        self.dismiss(None)


# (id akce v keymap.py, volba) – pořadí v dialogu skrytí nálezu (#257)
ALLOW_CHOICES: tuple[tuple[str, str], ...] = (
    ("allow_false_positive", "false_positive"),
    ("allow_accepted_risk", "accepted_risk"),
    ("allow_test_data", "test_data"),
    ("allow_custom", "custom"),
)


class AllowReasonDialog(ModalScreen[str | None]):
    """Proč skrýt nález (#257): druh důvodu jednou klávesou, `custom` = vlastní text.

    Vrací druh (`false_positive`, `accepted_risk`, `test_data`), `custom`, nebo None (zrušeno).
    """

    BINDINGS = [Binding("escape", "cancel", _("zrušit"), key_display="esc"), *bindings("allow")]
    # výchozí tlačítko je Zrušit: enter nic neskryje, důvod se volí klávesou nebo myší
    AUTO_FOCUS = "#cancel"

    def __init__(self, check_id: str) -> None:
        super().__init__()
        self.check_id = check_id

    def compose(self) -> ComposeResult:
        keymap = getattr(self.app, "keymap_ids", None)
        with Vertical(classes="dialog", id="allow-reason") as box:
            box.border_title = " {title} ".format(title=_("Skrýt nález"))
            yield Static(
                _("Proč skrýt nález {check_id}? (uloží se do config.toml)").format(
                    check_id=self.check_id
                )
            )
            with Vertical(id="allow-choices"):
                for action_id, choice in ALLOW_CHOICES:
                    key = key_label(action_id, keymap)
                    yield Button(
                        f"{key}  {BY_ID[action_id].description}",
                        id=f"kind-{choice}",
                        compact=True,
                    )
            with Horizontal(classes="buttons"):
                yield Button(_("Zrušit"), id="cancel")
            yield Static(_("klávesa = zvolit důvod · esc zrušit"), classes="hint")

    @on(Button.Pressed)
    def _pressed(self, event: Button.Pressed) -> None:
        if event.button.id and event.button.id.startswith("kind-"):
            self.dismiss(event.button.id.removeprefix("kind-"))
        else:
            self.dismiss(None)

    def action_choose(self, choice: str) -> None:
        self.dismiss(choice)

    def action_cancel(self) -> None:
        self.dismiss(None)
