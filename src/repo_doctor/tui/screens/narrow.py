"""Terminal narrower than the minimum (#220): a clear message instead of a scattered layout."""

from __future__ import annotations

from textual.app import ComposeResult
from textual.containers import Center, Middle
from textual.screen import Screen
from textual.widgets import Static

MIN_WIDTH = 80


class TooNarrowScreen(Screen[None]):
    """Covers the application until the terminal is at least `MIN_WIDTH` columns wide."""

    DEFAULT_CSS = """
    TooNarrowScreen { align: center middle; }
    TooNarrowScreen Static { width: auto; max-width: 60; padding: 1 2; text-align: center; }
    """

    def __init__(self, width: int) -> None:
        super().__init__()
        self.width = width

    def compose(self) -> ComposeResult:
        with Middle(), Center():
            yield Static(self.message(self.width), id="narrow")

    @staticmethod
    def message(width: int) -> str:
        return f"repo-doctor needs a terminal at least {MIN_WIDTH} columns wide (now {width}).\nWiden the window or make the font smaller – the screen comes back by itself."

    def update_width(self, width: int) -> None:
        self.width = width
        self.query_one("#narrow", Static).update(self.message(width))
