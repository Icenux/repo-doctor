"""Modal dialogs. A confirmation dialog always has "Cancel" as the default choice."""

from __future__ import annotations

from rich.text import Text
from textual import on
from textual.app import ComposeResult
from textual.binding import Binding
from textual.containers import Horizontal, Vertical, VerticalScroll
from textual.screen import ModalScreen
from textual.widgets import Button, Input, Label, Static

from repo_doctor.keymap import BY_ID, key_label
from repo_doctor.tui.bindings import bindings


class ConfirmDialog(ModalScreen[bool]):
    """Yes/no dialog. Esc and the default button = Cancel."""

    BINDINGS = [
        Binding("escape", "cancel", "cancel", key_display="esc"),
        Binding("left,h", "button('cancel')", show=False),
        Binding("right,l", "button('ok')", show=False),
    ]

    def __init__(
        self,
        title: str,
        body: str | Text,
        *,
        confirm_label: str = "Confirm",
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
                yield Static(self.body, id="confirm-body")  # a long list scrolls
            with Horizontal(classes="buttons"):
                yield Button("Cancel", id="cancel")
                yield Button(
                    self.confirm_label, id="ok", variant="error" if self.danger else "primary"
                )
            yield Static("tab switch · enter = selected button · esc cancel", classes="hint")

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
        """Arrows and h/l switch between the buttons (Cancel on the left, confirmation on the right)."""
        self.query_one(f"#{button_id}", Button).focus()


class InputDialog(ModalScreen[str | None]):
    """Text prompt (e.g. a reason for the allowlist). An empty value is not accepted."""

    BINDINGS = [Binding("escape", "cancel", "cancel", key_display="esc")]

    def __init__(
        self,
        title: str,
        prompt: str,
        *,
        placeholder: str = "",
        value: str = "",
        confirm_label: str = "Save",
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
                yield Button("Cancel", id="cancel")
                yield Button(self.confirm_label, id="ok", variant="primary")
            yield Static("enter save · esc cancel", classes="hint")

    def on_mount(self) -> None:
        self.query_one(Input).focus()

    def _submit(self) -> None:
        value = self.query_one(Input).value.strip()
        if not value:
            self.query_one("#error", Static).update("Fill in a value.")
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


# (action id in keymap.py, choice) – order in the dialog for hiding a finding (#257)
ALLOW_CHOICES: tuple[tuple[str, str], ...] = (
    ("allow_false_positive", "false_positive"),
    ("allow_accepted_risk", "accepted_risk"),
    ("allow_test_data", "test_data"),
    ("allow_custom", "custom"),
)


class AllowReasonDialog(ModalScreen[str | None]):
    """Why hide a finding (#257): the kind of reason with one key, `custom` = own text.

    Returns the kind (`false_positive`, `accepted_risk`, `test_data`), `custom`, or None (cancelled).
    """

    BINDINGS = [Binding("escape", "cancel", "cancel", key_display="esc"), *bindings("allow")]
    # the default button is Cancel: enter hides nothing, the reason is chosen by key or mouse
    AUTO_FOCUS = "#cancel"

    def __init__(self, check_id: str) -> None:
        super().__init__()
        self.check_id = check_id

    def compose(self) -> ComposeResult:
        keymap = getattr(self.app, "keymap_ids", None)
        with Vertical(classes="dialog", id="allow-reason") as box:
            box.border_title = " {title} ".format(title="Hide finding")
            yield Static(f"Why hide finding {self.check_id}? (saved to config.toml)")
            with Vertical(id="allow-choices"):
                for action_id, choice in ALLOW_CHOICES:
                    key = key_label(action_id, keymap)
                    yield Button(
                        f"{key}  {BY_ID[action_id].description}",
                        id=f"kind-{choice}",
                        compact=True,
                    )
            with Horizontal(classes="buttons"):
                yield Button("Cancel", id="cancel")
            yield Static("key = choose the reason · esc cancel", classes="hint")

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
