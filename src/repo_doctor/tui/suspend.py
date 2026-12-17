"""Pozastavení TUI pro program v terminálu, které se vždy vrátí."""

from __future__ import annotations

from collections.abc import Iterator
from contextlib import contextmanager
from typing import Any


@contextmanager
def suspended(app: Any) -> Iterator[None]:
    """Jako `App.suspend()`, ale obrazovka se obnoví i po výjimce.

    Textual obnoví aplikaci jen po normálním konci bloku; výjimka uvnitř (např. chybějící
    editor) nechala terminál prázdný a aplikace přestala reagovat. Výjimka se vyhodí znovu
    až po obnovení."""
    error: BaseException | None = None
    with app.suspend():
        try:
            yield
        except BaseException as err:
            error = err
    if error is not None:
        raise error
