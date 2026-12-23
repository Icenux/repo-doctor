"""Check documentation (`docs/checks/<id>.md`) – the same text for `explain` and the TUI detail."""

from __future__ import annotations

import re
from collections.abc import Sequence
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path

from repo_doctor.models import Confidence, Finding


@dataclass(frozen=True)
class CheckDoc:
    check_id: str
    text: str

    def section(self, heading: str) -> str:
        m = re.search(
            rf"^## {re.escape(heading)}\s*\n(.*?)(?=^## |\Z)", self.text, re.MULTILINE | re.DOTALL
        )
        return m.group(1).strip() if m else ""

    @property
    def what(self) -> str:
        return self.section("What the check looks for")

    @property
    def why(self) -> str:
        return self.section("Why it matters")

    @property
    def steps(self) -> list[str]:
        return [
            re.sub(r"^\d+\.\s*", "", line).strip()
            for line in self.section("Steps").splitlines()
            if line.strip()
        ]

    def _numbered(self, heading: str) -> list[str]:
        return [
            re.sub(r"^\d+\.\s*", "", line).strip()
            for line in self.section(heading).splitlines()
            if line.strip()
        ]

    @property
    def treatment(self) -> list[str]:
        """What the treatment does (#216) – only for checks with an automatic fix."""
        return self._numbered("What the treatment does")

    @property
    def left(self) -> list[str]:
        """What is left to do by hand after the treatment (optional)."""
        return self._numbered("What is left to you")

    @property
    def left_guess(self) -> list[str]:
        """What is left to do by hand when all findings of the check are only a guess (#252) – optional."""
        return self._numbered("What is left to you for a guess")

    @property
    def note(self) -> str:
        return self.section("Note")


def left_steps(doc: CheckDoc, findings: Sequence[Finding]) -> list[str]:
    """ "What is left to you" steps for the findings; if all of them are only a guess and the check
    documentation has its own section for a guess, that one applies (e.g. an `.env` with
    placeholder values only has not leaked anything)."""
    if findings and all(f.confidence is Confidence.GUESS for f in findings) and doc.left_guess:
        return doc.left_guess
    return doc.left


def _candidates() -> list[Path]:
    here = Path(__file__).resolve().parent
    return [here / "_checkdocs", here.parent.parent / "docs" / "checks"]


@lru_cache(maxsize=128)
def load(check_id: str) -> CheckDoc | None:
    """Documentation of a check (`<id>.md`), packaged or from the source tree."""
    if not re.fullmatch(r"[a-z0-9-]+", check_id):
        return None
    for base in _candidates():
        file = base / f"{check_id}.md"
        if file.is_file():
            return CheckDoc(check_id, file.read_text("utf-8"))
    return None
