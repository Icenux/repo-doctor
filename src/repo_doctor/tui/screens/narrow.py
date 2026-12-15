"""Terminál užší než minimum (#220): místo rozsypaného rozložení srozumitelná hláška."""

from __future__ import annotations

from textual.app import ComposeResult
from textual.containers import Center, Middle
from textual.screen import Screen
from textual.widgets import Static

from repo_doctor.i18n import _

MIN_WIDTH = 80


class TooNarrowScreen(Screen[None]):
    """Překryje aplikaci, dokud terminál nebude aspoň `MIN_WIDTH` sloupců široký."""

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
        return _(
            "repo-doctor potřebuje terminál široký aspoň {min} sloupců (teď {width}).\n"
            "Rozšiř okno nebo zmenši písmo – obrazovka se vrátí sama."
        ).format(min=MIN_WIDTH, width=width)

    def update_width(self, width: int) -> None:
        self.width = width
        self.query_one("#narrow", Static).update(self.message(width))
