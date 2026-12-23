"""Suspending the TUI for a terminal program, always resuming afterwards."""

from __future__ import annotations

from collections.abc import Iterator
from contextlib import contextmanager
from typing import Any


@contextmanager
def suspended(app: Any) -> Iterator[None]:
    """Like `App.suspend()`, but the screen is restored even after an exception.

    Textual restores the application only after a normal end of the block; an exception inside (e.g. a missing
    editor) left the terminal empty and the application stopped responding. The exception is re-raised
    only after restoring."""
    error: BaseException | None = None
    with app.suspend():
        try:
            yield
        except BaseException as err:
            error = err
    if error is not None:
        raise error
