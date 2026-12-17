"""Dokumentace kontrol (`docs/checks/<id>.md`, anglicky `docs/checks/en/<id>.md`) – stejný
text pro `explain` i detail v TUI."""

from __future__ import annotations

import re
from collections.abc import Sequence
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path

from repo_doctor.i18n import _, language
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
        return self.section(_("Co kontrola hledá"))

    @property
    def why(self) -> str:
        return self.section(_("Proč to vadí"))

    @property
    def steps(self) -> list[str]:
        return [
            re.sub(r"^\d+\.\s*", "", line).strip()
            for line in self.section(_("Postup")).splitlines()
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
        """Co udělá léčba (#216) – jen u kontrol s automatickou opravou."""
        return self._numbered(_("Co udělá léčba"))

    @property
    def left(self) -> list[str]:
        """Co po léčbě zbývá udělat ručně (nepovinné)."""
        return self._numbered(_("Co zbývá na tobě"))

    @property
    def left_guess(self) -> list[str]:
        """Co zbývá ručně, když jsou všechny nálezy kontroly jen odhad (#252) – nepovinné."""
        return self._numbered(_("Co zbývá na tobě u odhadu"))

    @property
    def note(self) -> str:
        return self.section(_("Poznámka"))


def left_steps(doc: CheckDoc, findings: Sequence[Finding]) -> list[str]:
    """Kroky „Co zbývá na tobě“ k nálezům; jsou-li všechny jen odhad a popis kontroly má vlastní
    sekci pro odhad, platí ta (např. `.env` jen se zástupnými hodnotami nic neprozradil)."""
    if findings and all(f.confidence is Confidence.GUESS for f in findings) and doc.left_guess:
        return doc.left_guess
    return doc.left


def _candidates() -> list[Path]:
    here = Path(__file__).resolve().parent
    return [here / "_checkdocs", here.parent.parent / "docs" / "checks"]


def load(check_id: str) -> CheckDoc | None:
    """Dokumentace v jazyce rozhraní (`en/<id>.md`), jinak česká."""
    return _load(check_id, language())


@lru_cache(maxsize=128)
def _load(check_id: str, lang: str) -> CheckDoc | None:
    if not re.fullmatch(r"[a-z0-9-]+", check_id):
        return None
    for base in _candidates():
        names = [f"{lang}/{check_id}.md"] if lang != "cs" else []
        for name in [*names, f"{check_id}.md"]:
            file = base / name
            if file.is_file():
                return CheckDoc(check_id, file.read_text("utf-8"))
    return None
