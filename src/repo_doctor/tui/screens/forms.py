"""Dialogs for folders, hostings and cloning."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from pydantic import ValidationError
from textual import on, work
from textual.app import ComposeResult
from textual.binding import Binding
from textual.containers import Horizontal, Vertical, VerticalScroll
from textual.screen import ModalScreen
from textual.widgets import Button, Checkbox, Input, Label, Select, Static

from repo_doctor.config import ForgeConfig, RootConfig, format_validation_error
from repo_doctor.discovery import suggest_depth
from repo_doctor.forges.base import ForgeRepo
from repo_doctor.paths import absolute_root, expand_path
from repo_doctor.tui.bindings import bindings
from repo_doctor.tui.screens.base import ThreadWorkMixin, deliver
from repo_doctor.tui.screens.dialogs import ConfirmDialog
from repo_doctor.tui.widgets.forms import (
    ExistingDir,
    IntRange,
    PathInput,
    PathSuggester,
    split_list,
)


class RootDialog(ThreadWorkMixin, ModalScreen[RootConfig | None]):
    """Adding / editing a watched folder."""

    help_context = "dialog"

    BINDINGS = [Binding("escape", "cancel", "cancel"), *bindings("dialog")]

    def __init__(self, root: RootConfig | None = None) -> None:
        super().__init__()
        self.root = root
        self._suggested: str | None = (
            None  # depth filled into the field by the suggestion (not by the user)
        )

    def compose(self) -> ComposeResult:
        r = self.root
        with VerticalScroll(classes="dialog wide") as box:
            box.border_title = " Edit folder " if r else " Add folder "
            yield Label("Path (tab completes the suggestion)")
            yield PathInput(
                compact=True,
                value=r.path if r else "",
                placeholder="~/projekty",
                suggester=PathSuggester(),
                validators=[ExistingDir()],
                id="path",
            )
            yield Static("", classes="hint", id="found")
            yield Label("Search depth (0–12)")
            yield Input(
                compact=True,
                value=str(r.depth if r else 3),
                validators=[IntRange(0, 12)],
                id="depth",
            )
            yield Label("Exclude patterns (comma-separated, e.g. **/archive/**)")
            yield Input(compact=True, value=", ".join(r.exclude) if r else "", id="exclude")
            yield Checkbox(
                compact=True,
                label="Follow symlinks",
                value=r.follow_symlinks if r else False,
                id="symlinks",
            )
            yield Checkbox(
                compact=True, label="Enabled", value=r.enabled if r else True, id="enabled"
            )
            yield Static("", classes="error", id="error")
            with Horizontal(classes="buttons"):
                yield Button("Cancel", id="cancel")
                yield Button("Save", id="ok", variant="primary")
            yield Static(dialog_hint(self), classes="hint")

    def on_mount(self) -> None:
        self.query_one("#path", Input).focus()
        if self.root:
            self._probe(self.root.path)

    @on(Input.Changed, "#path")
    def _path_changed(self, event: Input.Changed) -> None:
        if event.validation_result and event.validation_result.is_valid:
            self._probe(event.value)
        else:
            self.query_one("#found", Static).update("")

    @work(thread=True, exclusive=True, group="probe")
    def _probe(self, value: str) -> None:
        depth, count = suggest_depth(expand_path(value), max_depth=5)
        text = (
            f"found {count} repositories · suggested depth {depth}"
            if count
            else "no git repositories yet (to depth 5)"
        )
        deliver(self, self._probed, value, text, depth, count)

    def _probed(self, value: str, text: str, depth: int, count: int) -> None:
        # the thread can only be cancelled after it finishes: a late result for a path being typed must not overwrite the current one
        if value != self.query_one("#path", Input).value:
            return
        self.query_one("#found", Static).update(text)
        depth_in = self.query_one("#depth", Input)
        # for a new folder we prefill the field with the suggestion, but do not overwrite the user's value
        if self.root is None and count and depth_in.value in ("3", self._suggested):
            self._suggested = str(depth)
            depth_in.value = self._suggested

    def _build(self) -> RootConfig | None:
        error = self.query_one("#error", Static)
        path_in = self.query_one("#path", Input)
        depth_in = self.query_one("#depth", Input)
        for inp in (path_in, depth_in):
            res = inp.validate(inp.value)
            if res and not res.is_valid:
                label = "Path" if inp.id == "path" else "Depth"
                error.update(f"{label}: {'; '.join(res.failure_descriptions)}")
                inp.focus()
                return None
        try:
            return RootConfig(
                path=absolute_root(path_in.value),
                depth=int(depth_in.value),
                exclude=split_list(self.query_one("#exclude", Input).value),
                follow_symlinks=self.query_one("#symlinks", Checkbox).value,
                enabled=self.query_one("#enabled", Checkbox).value,
            )
        except ValidationError as err:
            error.update(format_validation_error(err, "folder"))
            return None

    def action_save(self) -> None:
        root = self._build()
        if root is not None:
            self.dismiss(root)

    @on(Input.Submitted)
    def _submitted(self) -> None:
        self.action_save()

    @on(Button.Pressed, "#ok")
    def _ok(self) -> None:
        self.action_save()

    @on(Button.Pressed, "#cancel")
    def _cancel_btn(self) -> None:
        self.dismiss(None)

    def action_cancel(self) -> None:
        self.dismiss(None)


def dialog_hint(screen: ModalScreen[Any]) -> str:
    """Uniform help of form dialogs (save key per the current mapping)."""
    key = getattr(screen.app, "key", lambda _id: "ctrl+s")("dialog_save")
    return f"tab next field · enter / {key} save · esc cancel"


@dataclass
class ForgeFormResult:
    config: ForgeConfig
    token: str | None  # new token for the keyring / file (otherwise None)
    allow_http_host: str | None = None  # host the user confirmed for allow_http_hosts


TOKEN_SOURCES = [
    ("system keyring (recommended)", "keyring"),
    ("file with 600 permissions (server without a keyring)", "file"),
    ("environment variable", "env"),
    ("command (e.g. pass)", "cmd"),
    ("no token (public data only)", "none"),
]
FORGE_TYPES = [
    ("GitHub", "github"),
    ("Forgejo", "forgejo"),
    ("Gitea", "gitea"),
    ("GitLab", "gitlab"),
]


class ForgeDialog(ModalScreen[ForgeFormResult | None]):
    """Adding / editing a hosting. The token is never shown (the field is masked and empty)."""

    help_context = "dialog"

    BINDINGS = [Binding("escape", "cancel", "cancel"), *bindings("dialog")]

    def __init__(
        self,
        forge: ForgeConfig | None = None,
        existing_names: set[str] | None = None,
        *,
        offer_http_allow: bool = False,
    ) -> None:
        super().__init__()
        self.forge = forge
        self.existing = (existing_names or set()) - ({forge.name} if forge else set())
        # for an http:// URL outside allow_http_hosts offers to add the host (otherwise just an error with instructions)
        self.offer_http_allow = offer_http_allow

    def compose(self) -> ComposeResult:
        f = self.forge
        with VerticalScroll(classes="dialog wide") as box:
            box.border_title = " Edit hosting " if f else " Add hosting "
            yield Label("Type")
            yield Select(
                compact=True,
                options=FORGE_TYPES,
                value=f.type if f else "github",
                allow_blank=False,
                id="type",
            )
            yield Label("Name (unique, e.g. github or home-forgejo)")
            yield Input(compact=True, value=f.name if f else "", placeholder="github", id="name")
            yield Label("Instance URL (empty = github.com / gitlab.com)")
            yield Input(
                compact=True,
                value=f.url or "" if f else "",
                placeholder="https://git.example.ts.net:3000",
                id="url",
            )
            yield Label("User / organization (optional)")
            with Horizontal(classes="row"):
                yield Input(
                    compact=True,
                    value=f.user or "" if f else "",
                    placeholder="user",
                    id="user",
                )
                yield Input(
                    compact=True,
                    value=f.org or "" if f else "",
                    placeholder="organization / group",
                    id="org",
                )
            yield Label("Token source")
            yield Select(
                compact=True,
                options=TOKEN_SOURCES,
                value=(f.token_source if f else "keyring") or "keyring",
                allow_blank=False,
                id="source",
            )
            yield Input(
                compact=True,
                password=True,
                placeholder="paste the token (empty = unchanged)",
                id="token",
            )
            yield Input(
                compact=True,
                value=f.token_env or "" if f else "",
                placeholder="variable name, e.g. FORGEJO_TOKEN",
                id="token_env",
            )
            yield Input(
                compact=True,
                value=f.token_cmd or "" if f else "",
                placeholder="command, e.g. pass show git/forgejo",
                id="token_cmd",
            )
            yield Checkbox(
                compact=True,
                label="Verify the TLS certificate",
                value=f.verify_tls if f else True,
                id="verify",
            )
            yield Input(
                compact=True,
                value=f.ca_bundle or "" if f else "",
                placeholder="custom CA (path to .pem) – for self-signed",
                id="ca",
            )
            yield Static("", classes="error", id="tls-warning")
            yield Label("Clone protocol")
            yield Select(
                compact=True,
                options=[("SSH", "ssh"), ("HTTPS", "https")],
                value=f.clone_protocol if f else "ssh",
                allow_blank=False,
                id="proto",
            )
            yield Static("", classes="error", id="error")
            with Horizontal(classes="buttons"):
                yield Button("Cancel", id="cancel")
                yield Button("Save", id="ok", variant="primary")
            yield Static(
                "The token is never shown or saved to config.toml (keyring or a 600-permission file).\n"
                + dialog_hint(self),
                classes="hint",
            )

    def on_mount(self) -> None:
        self._sync_fields()
        self.query_one("#type", Select).focus()

    @on(Select.Changed)
    @on(Checkbox.Changed)
    def _changed(self) -> None:
        self._sync_fields()

    def _sync_fields(self) -> None:
        source = self.query_one("#source", Select).value
        token_input = self.query_one("#token", Input)
        token_input.display = source in ("keyring", "file")
        token_input.placeholder = (
            "paste the token – saved to a file with 600 permissions (empty = unchanged)"
            if source == "file"
            else "paste the token – saved to the keyring, or to a file if it is unavailable (empty = unchanged)"
        )
        self.query_one("#token_env").display = source == "env"
        self.query_one("#token_cmd").display = source == "cmd"
        verify = self.query_one("#verify", Checkbox).value
        self.query_one("#tls-warning", Static).update(
            ""
            if verify
            else "⚠ TLS verification is off – the connection can be eavesdropped. Better set a custom CA."
        )
        name = self.query_one("#name", Input)
        if not name.value and self.forge is None:
            name.placeholder = str(self.query_one("#type", Select).value)

    def _build(self) -> ForgeFormResult | None:
        def val(wid: str) -> str | None:
            v = self.query_one(f"#{wid}", Input).value.strip()
            return v or None

        ftype = str(self.query_one("#type", Select).value)
        name = val("name") or ftype
        source = str(self.query_one("#source", Select).value)
        error = self.query_one("#error", Static)
        if name in self.existing:
            error.update(f"A hosting named {name} already exists.")
            return None
        try:
            config = ForgeConfig(
                name=name,
                type=ftype,
                url=val("url"),
                user=val("user"),
                org=val("org"),
                token_source=source,
                token_env=val("token_env") if source == "env" else None,
                token_cmd=val("token_cmd") if source == "cmd" else None,
                verify_tls=self.query_one("#verify", Checkbox).value,
                ca_bundle=val("ca"),
                clone_protocol=str(self.query_one("#proto", Select).value),
                enabled=self.forge.enabled if self.forge else True,
            )
        except ValidationError as err:
            error.update(format_validation_error(err, "hosting"))
            return None
        token = (
            self.query_one("#token", Input).value.strip() if source in ("keyring", "file") else ""
        )
        return ForgeFormResult(config, token or None)

    def action_save(self) -> None:
        from repo_doctor.forges import insecure_reason

        result = self._build()
        if result is None:
            return
        reason = insecure_reason(
            result.config, getattr(self.app, "key", lambda _id: None)("screen_settings")
        )
        if reason is None:
            self.dismiss(result)
            return
        if not self.offer_http_allow:
            self.query_one("#error", Static).update(reason)
            return
        host = urlsplit(result.config.base_url).hostname or ""

        def answered(ok: bool | None) -> None:
            if ok:
                result.allow_http_host = host
                self.dismiss(result)
            else:
                self.query_one("#error", Static).update(reason)

        self.app.push_screen(
            ConfirmDialog(
                "Unencrypted connection",
                f"The instance URL uses http:// – the token and data will travel over the network unencrypted.\nThat is fine only on a trusted network where a VPN provides encryption (e.g. Tailscale). On the public internet anyone along the way can read it.\n\nAdd {host} to allow_http_hosts?",
                confirm_label="Allow http for this host",
                danger=True,
            ),
            answered,
        )

    @on(Input.Submitted)
    @on(Button.Pressed, "#ok")
    def _ok(self) -> None:
        self.action_save()

    @on(Button.Pressed, "#cancel")
    def _cancel_btn(self) -> None:
        self.dismiss(None)

    def action_cancel(self) -> None:
        self.dismiss(None)


@dataclass
class CloneRequest:
    url: str
    dest: Path


class CloneDialog(ModalScreen[CloneRequest | None]):
    """Choice of the target folder for a clone. Default button = Cancel, an existing target is refused."""

    help_context = "dialog"

    BINDINGS = [Binding("escape", "cancel", "cancel"), *bindings("dialog")]

    def __init__(self, repo: ForgeRepo, roots: list[RootConfig], protocol: str) -> None:
        super().__init__()
        self.repo = repo
        self.roots = [r for r in roots if r.enabled]
        self.protocol = protocol

    @property
    def url(self) -> str:
        return (
            (self.repo.clone_ssh if self.protocol == "ssh" else self.repo.clone_https)
            or self.repo.clone_https
            or self.repo.clone_ssh
        )

    def compose(self) -> ComposeResult:
        with Vertical(classes="dialog wide") as box:
            box.border_title = f" Clone {self.repo.full_name} "
            yield Label("Target watched folder")
            yield Select(
                compact=True,
                options=[(r.path, r.path) for r in self.roots],
                value=self.roots[0].path if self.roots else Select.BLANK,
                id="root",
            )
            yield Label("Folder name")
            yield Input(compact=True, value=self.repo.name, id="dirname")
            yield Static("", id="target", classes="hint")
            yield Static("", classes="error", id="error")
            with Horizontal(classes="buttons"):
                yield Button("Cancel", id="cancel")
                yield Button("Clone", id="ok", variant="primary")
            yield Static(
                "Cloning happens only after confirmation; nothing overwrites an existing folder.\n"
                + dialog_hint(self),
                classes="hint",
            )

    def on_mount(self) -> None:
        self._update()
        self.query_one("#cancel", Button).focus()

    def _dest(self) -> Path | None:
        root = self.query_one("#root", Select).value
        name = self.query_one("#dirname", Input).value.strip()
        if not isinstance(root, str) or not name or "/" in name or name in (".", ".."):
            return None
        return expand_path(root) / name

    @on(Select.Changed)
    @on(Input.Changed)
    def _update(self) -> None:
        dest = self._dest()
        self.query_one("#target", Static).update(
            f"git clone {self.url}\n  → {dest}" if dest else ""
        )
        error = ""
        if dest is None:
            error = "Choose a folder and a valid name."
        elif dest.exists():
            error = (
                "The target already exists – the clone will not overwrite it, choose another name."
            )
        self.query_one("#error", Static).update(error)

    @on(Input.Submitted)
    @on(Button.Pressed, "#ok")
    def action_save(self) -> None:
        dest = self._dest()
        if dest is None or dest.exists() or not self.url:
            self._update()
            return
        self.dismiss(CloneRequest(self.url, dest))

    @on(Button.Pressed, "#cancel")
    def _cancel_btn(self) -> None:
        self.dismiss(None)

    def action_cancel(self) -> None:
        self.dismiss(None)
