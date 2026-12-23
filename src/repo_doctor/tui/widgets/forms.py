"""Form widgets: path suggestions and validators."""

from __future__ import annotations

import os
from pathlib import Path

from textual.binding import Binding
from textual.suggester import Suggester
from textual.validation import ValidationResult, Validator
from textual.widgets import Input

from repo_doctor.paths import expand_path


class PathSuggester(Suggester):
    """Suggests directories based on what exists on disk (keeps `~`)."""

    def __init__(self) -> None:
        super().__init__(use_cache=False, case_sensitive=True)

    async def get_suggestion(self, value: str) -> str | None:
        if not value:
            return None
        expanded = str(expand_path(value))
        if value.endswith("/"):
            base, prefix = Path(expanded), ""
        else:
            base, prefix = Path(expanded).parent, Path(expanded).name
        try:
            names = sorted(
                e.name
                for e in os.scandir(base)
                if e.is_dir()
                and e.name.startswith(prefix)
                and (prefix or not e.name.startswith("."))
            )
        except OSError:
            return None
        if not names:
            return None
        head = value if value.endswith("/") else value[: len(value) - len(prefix)]
        return head + names[0] + "/"


class PathInput(Input):
    """Path input: Tab accepts the suggestion (if any), otherwise moves to the next field."""

    BINDINGS = [Binding("tab", "accept_or_next", "complete", show=False)]

    def action_accept_or_next(self) -> None:
        suggestion = getattr(self, "_suggestion", "")
        if suggestion and suggestion != self.value:
            self.value = suggestion
            self.cursor_position = len(self.value)
        else:
            self.screen.focus_next()


class ExistingDir(Validator):
    def validate(self, value: str) -> ValidationResult:
        if not value.strip():
            return self.failure("enter a path")
        path = expand_path(value.strip())
        if not path.exists():
            return self.failure(f"{path} does not exist")
        if not path.is_dir():
            return self.failure(f"{path} is not a folder")
        return self.success()


class IntRange(Validator):
    def __init__(self, low: int, high: int) -> None:
        super().__init__()
        self.low, self.high = low, high

    def validate(self, value: str) -> ValidationResult:
        try:
            n = int(value)
        except ValueError:
            return self.failure("must be a whole number")
        if not self.low <= n <= self.high:
            return self.failure(f"range {self.low}–{self.high}")
        return self.success()


class PositiveNumber(Validator):
    def validate(self, value: str) -> ValidationResult:
        try:
            n = float(value)
        except ValueError:
            return self.failure("must be a number")
        return self.success() if n > 0 else self.failure("must be greater than 0")


def split_list(value: str) -> list[str]:
    return [v.strip() for v in value.split(",") if v.strip()]
