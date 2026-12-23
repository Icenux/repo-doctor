"""Help: a tab for the current screen and an "All" tab (texts from `helptext`, shortcuts from the registry)."""

from __future__ import annotations

from typing import TYPE_CHECKING, Any, Literal

from rich.cells import cell_len
from rich.console import Group, RenderableType
from rich.style import Style
from rich.table import Table
from rich.text import Text
from textual.app import ComposeResult
from textual.binding import Binding
from textual.containers import VerticalScroll
from textual.screen import ModalScreen
from textual.widgets import Static

from repo_doctor.keymap import CONTEXTS, grouped
from repo_doctor.tui.helptext import GENERAL, PAGES
from repo_doctor.tui.screens.base import NavMixin

if TYPE_CHECKING:
    from repo_doctor.tui.app import RepoDoctorApp

Tab = Literal["screen", "all"]


class HelpScreen(NavMixin, ModalScreen[Any]):
    BINDINGS = [
        Binding("escape,question_mark,q", "dismiss_help", "close", key_display="esc"),
        Binding("tab,shift+tab,left,right", "switch_tab", "switch tab", show=False),
        Binding("j,down", "scroll_down", show=False),
        Binding("k,up", "scroll_up", show=False),
    ]

    def __init__(self, context: str = "global", tab: Tab = "screen") -> None:
        super().__init__()
        self.context = context if context in CONTEXTS else "global"
        # a screen without its own help (global context) shows "All" right away
        self.tab: Tab = "all" if self.context == "global" else tab

    @property
    def rd(self) -> RepoDoctorApp:
        return self.app  # type: ignore[return-value]

    def compose(self) -> ComposeResult:
        with VerticalScroll():
            yield Static(id="help-body")

    def on_mount(self) -> None:
        # a modal screen does not let application shortcuts through, so we add them (including remapped ones)
        keys = self.rd.keymap_ids
        self._bindings.bind(keys["help_all"], "show_all", "full help (everything)", show=False)
        self._bindings.bind(keys["help"], "dismiss_help", "close", show=False)
        self.show(self.tab)

    # ------------------------------------------------------------------ obsah
    def show(self, tab: Tab) -> None:
        self.tab = tab
        scroll = self.query_one(VerticalScroll)
        mark = {"screen": "○", "all": "○"}
        mark[tab] = "◉"
        screen_tab = f"{mark['screen']} {'This screen'}"
        scroll.border_title = f" {'help'} · {screen_tab}  {mark['all']} {'All'} "
        scroll.border_subtitle = " tab switches · esc closes "
        body = self._all() if tab == "all" else self._screen()
        self.query_one("#help-body", Static).update(body)
        scroll.scroll_home(animate=False)

    def _shortcuts(
        self, contexts: tuple[str, ...], *, first_heading: bool = True
    ) -> RenderableType:
        p = self.rd.palette
        table = Table.grid(padding=(0, 2))
        # keys right-aligned by hand: rich drops the trailing space when right-aligning
        # and the key would stick to the right edge of its highlighted field (#285)
        table.add_column(no_wrap=True)
        table.add_column(style=Style(color=p.text))
        cap = Style(color=p.background, bgcolor=p.accent, bold=True)
        groups = grouped(self.rd.keymap_ids, contexts)
        key_w = max((cell_len(key) for items in groups.values() for key, _d in items), default=1)
        for n, (context, items) in enumerate(groups.items()):
            if not items:
                continue
            table.add_row(Text(""), Text(""))
            if n or first_heading:
                table.add_row(
                    Text(""), Text(context.upper(), style=Style(color=p.accent, bold=True))
                )
            for key, desc in items:
                cell = Text(" " * (key_w - cell_len(key)))
                cell.append(f" {key} ", style=cap)
                table.add_row(cell, Text(desc))
        return table

    def _bullet(self, text: str) -> RenderableType:
        """Bullet whose wrapped line continues below the text, not at the left edge (#285)."""
        style = Style(color=self.rd.palette.text)
        grid = Table.grid()
        grid.add_column(no_wrap=True)
        grid.add_column()
        grid.add_row(Text("  • ", style=style), Text(text, style=style))
        return grid

    def _heading(self, text: str) -> Text:
        return Text(text.upper(), style=Style(color=self.rd.palette.accent, bold=True))

    def _screen(self) -> RenderableType:
        p = self.rd.palette
        page = PAGES.get(self.context)
        parts: list[RenderableType] = [self._heading(CONTEXTS[self.context])]
        if page is not None:
            parts.append(Text(page.intro, style=Style(color=p.text)))
            for point in page.points:
                parts.append(self._bullet(point))
        contexts = tuple(dict.fromkeys((self.context, "nav", "global")))
        parts.append(self._shortcuts(contexts, first_heading=False))
        parts.append(
            Text(
                "\n{key} opens the full help (the All tab).".format(key=self.rd.key("help_all")),
                style=Style(color=p.muted),
            )
        )
        return Group(*parts)

    def _all(self) -> RenderableType:
        p = self.rd.palette
        parts: list[RenderableType] = []
        for title, paragraphs in GENERAL:
            parts.append(Text(""))
            parts.append(self._heading(title))
            parts.extend(Text(para, style=Style(color=p.text)) for para in paragraphs)
        parts.append(self._shortcuts(tuple(CONTEXTS)))
        parts.append(
            Text(
                "\nEsc or ? closes the help.",
                style=Style(color=p.muted),
            )
        )
        return Group(*parts)

    # ------------------------------------------------------------------ akce
    def action_dismiss_help(self) -> None:
        self.dismiss(None)

    def action_show_all(self) -> None:
        self.show("all")

    def action_switch_tab(self) -> None:
        if self.context != "global":
            self.show("all" if self.tab == "screen" else "screen")

    def action_scroll_down(self) -> None:
        self.query_one(VerticalScroll).scroll_down()

    def action_scroll_up(self) -> None:
        self.query_one(VerticalScroll).scroll_up()
