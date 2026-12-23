"""Suspending the TUI restores it even after an exception (a missing editor must not leave the terminal blank)."""

from __future__ import annotations

from collections.abc import Iterator
from contextlib import contextmanager

import pytest

from repo_doctor.tui.suspend import suspended


class FakeApp:
    def __init__(self) -> None:
        self.events: list[str] = []

    @contextmanager
    def suspend(self) -> Iterator[None]:
        # just like Textual: restores only after the block ends normally
        self.events.append("suspend")
        yield
        self.events.append("resume")


def test_resumes_and_reraises_after_error() -> None:
    app = FakeApp()
    with pytest.raises(FileNotFoundError), suspended(app):
        raise FileNotFoundError("nonexistent-editor")
    assert app.events == ["suspend", "resume"]


def test_resumes_normally() -> None:
    app = FakeApp()
    with suspended(app):
        pass
    assert app.events == ["suspend", "resume"]
