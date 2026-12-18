"""Spodek obrazovky (#214): stavový řádek a klávesy generované z registru zkratek.

Vlevo jsou akce obrazovky, první (nebo `primary`) je zvýrazněná jako hlavní. Vpravo jsou
vždy `esc zpět`, `? nápověda` a `ctrl+p příkazy`.
"""

from __future__ import annotations

from typing import TYPE_CHECKING

from rich.style import Style
from rich.text import Text
from textual.widgets import Static

from repo_doctor.i18n import _
from repo_doctor.keymap import BY_ID, display_key

if TYPE_CHECKING:
    from repo_doctor.tui.app import RepoDoctorApp

Item = str | tuple[str, str]  # id akce z registru, (id akce, vlastní popis), nebo (klávesa, popis)
# vždy vpravo – v seznamech obrazovek se proto vynechávají
ALWAYS_IDS = {"back", "help", "command_palette", "quit"}
ALWAYS_LITERALS = {"esc", "q"}
STATUS_MARKS = {"information": "i", "warning": "!", "error": "✗", "progress": "⟳", "ok": "✓"}


class KeyBar(Static):
    DEFAULT_CSS = """
    KeyBar { height: 2; dock: bottom; background: $background; padding: 0 1; }
    """

    def __init__(self, items: list[Item], *, primary: str | None = None, **kwargs: object) -> None:
        super().__init__(**kwargs)  # type: ignore[arg-type]
        self.items = items
        self.primary = primary

    def on_mount(self) -> None:
        self.render_bar()

    def on_resize(self) -> None:
        self.render_bar()

    def set_items(self, items: list[Item], *, primary: str | None = None) -> None:
        self.items = items
        if primary is not None:
            self.primary = primary
        self.render_bar()

    def _parts(self, app: RepoDoctorApp) -> list[tuple[str, str, str]]:
        """(id, klávesa, popis) akcí obrazovky bez těch, které jsou vždy vpravo."""
        parts: list[tuple[str, str, str]] = []
        for item in self.items:
            action_id, desc = (item, None) if isinstance(item, str) else item
            if action_id in ALWAYS_IDS or action_id in ALWAYS_LITERALS:
                continue
            if action_id not in BY_ID:
                parts.append((action_id, action_id, desc or ""))
                continue
            action = BY_ID[action_id]
            key = app.keymap_ids.get(action_id, action.key)
            shown = action.label if action.label and key == action.key else display_key(key)
            parts.append((action_id, shown, desc or action.description))
        return parts

    def _always(self, app: RepoDoctorApp) -> list[tuple[str, str]]:
        return [
            ("esc", _("zpět")),
            (app.key("help"), _("nápověda")),
            (app.key("command_palette"), _("příkazy")),
        ]

    def render_bar(self) -> None:
        if not self.is_mounted:
            return
        app: RepoDoctorApp = self.app  # type: ignore[assignment]
        p = app.palette
        # stejně jako horní lišta: před rozvržením šířka okna bez odsazení (#285)
        width = max(10, self.size.width or app.size.width - 2) - 2
        parts = self._parts(app)
        primary = self.primary or (parts[0][0] if parts else None)
        right = Text()
        for key, desc in self._always(app):
            right.append(f" {key} ", style=Style(color=p.accent, bold=True))
            right.append(f"{desc} ", style=Style(color=p.muted))

        def cost(items: list[tuple[str, str, str]]) -> int:
            return sum(len(k) + len(d) + 4 for _i, k, d in items)

        while parts and cost(parts) + right.cell_len + 1 > width:
            # vypouští se zprava, hlavní akce zůstává
            idx = max(i for i, part in enumerate(parts) if part[0] != primary or len(parts) == 1)
            del parts[idx]
        keys = Text()
        for action_id, key, desc in parts:
            if action_id == primary:
                keys.append(
                    f" {key} ", style=Style(color=p.background, bgcolor=p.accent, bold=True)
                )
                keys.append(f" {desc} ", style=Style(color=p.text, bold=True))
            else:
                keys.append(f" {key} ", style=Style(color=p.accent, bgcolor=p.panel, bold=True))
                keys.append(f" {desc} ", style=Style(color=p.muted))
        gap = width - keys.cell_len - right.cell_len
        keys.append(" " * max(1, gap))
        keys.append_text(right)
        out = self._status_line(app, width)
        out.append("\n")
        out.append_text(keys)
        self.update(out)

    def _status_line(self, app: RepoDoctorApp, width: int) -> Text:
        p = app.palette
        msg = app.status_message()
        t = Text()
        if msg is None:
            return self._with_right(app, t, width)
        colors = {
            "information": p.accent,
            "ok": p.ok,
            "warning": p.med,
            "error": p.high,
            "progress": p.accent,
        }
        color = colors.get(msg.level, p.accent)
        t.append(f"{STATUS_MARKS.get(msg.level, 'i')} ", style=Style(color=color, bold=True))
        t.append(msg.text, style=Style(color=p.text))
        return self._with_right(app, t, width)

    def _with_right(self, app: RepoDoctorApp, left: Text, width: int) -> Text:
        """Doplní vpravo `status_right()` obrazovky (např. „Běží a čeká“ v úzkém terminálu)."""
        get = getattr(app.screen, "status_right", None)
        right = get() if callable(get) else None
        if not isinstance(right, Text) or not right.cell_len:
            left.truncate(width, overflow="ellipsis")
            return left
        right.truncate(max(10, width * 2 // 3), overflow="ellipsis")
        room = width - right.cell_len - 2
        left.truncate(max(0, room), overflow="ellipsis")
        left.append(" " * max(2, width - left.cell_len - right.cell_len))
        left.append_text(right)
        return left
