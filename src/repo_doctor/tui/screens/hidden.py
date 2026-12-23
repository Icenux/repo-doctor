"""Hidden findings of one repo: what was hidden by the allowlist, when and why.

Opened from the repo card (`h`). A hidden finding is not counted in the score, the repo is still
scanned. `a` returns the selected finding to the findings (removes the entry from config.toml).
"""

from __future__ import annotations

import contextlib
from dataclasses import dataclass
from typing import TYPE_CHECKING

from rich.style import Style
from rich.text import Text
from textual import on
from textual.app import ComposeResult
from textual.containers import Vertical
from textual.widgets import DataTable, Static

from repo_doctor import history
from repo_doctor.checks.secrets import merge_duplicates
from repo_doctor.config import AllowEntry, ConfigError
from repo_doctor.models import Finding, RepoResult
from repo_doctor.scoring import score
from repo_doctor.tui.bindings import bindings
from repo_doctor.tui.screens.base import BaseScreen
from repo_doctor.tui.widgets.chrome import TopBar
from repo_doctor.tui.widgets.keybar import KeyBar
from repo_doctor.words import count

if TYPE_CHECKING:
    from repo_doctor.tui.app import RepoDoctorApp

UNKNOWN_DATE = "not recorded"
GONE = "no longer found (last scan)"


@dataclass(frozen=True)
class HiddenRow:
    """One hidden finding: the allowlist entry and the finding (None = not in the last scan)."""

    fingerprint: str
    entry: AllowEntry | None
    finding: Finding | None

    @property
    def check(self) -> str:
        if self.finding is not None:
            return self.finding.check_id
        return self.entry.check if self.entry and self.entry.check else "?"

    @property
    def what(self) -> str:
        if self.finding is None:
            return GONE
        return f"{self.finding.title}: {self.finding.message}"

    @property
    def where(self) -> str:
        return self.finding.location.render() if self.finding is not None else ""

    @property
    def when(self) -> str:
        added = self.entry.added if self.entry is not None else None
        return added.isoformat() if added is not None else UNKNOWN_DATE

    @property
    def why(self) -> str:
        return self.entry.reason if self.entry is not None else "?"


def hidden_rows(repo: RepoResult, allowlist: list[AllowEntry]) -> list[HiddenRow]:
    """Hidden findings of the repo with their entries; entries of this repo whose finding is no
    longer found are listed too (they can be removed)."""
    by_hash = {a.hash: a for a in allowlist}
    rows: list[HiddenRow] = []
    seen: set[str] = set()
    for f in sorted(repo.hidden, key=lambda f: (-f.severity.rank, f.check_id)):
        fp = f.fingerprint(repo.name)
        if fp in seen:
            continue
        seen.add(fp)
        rows.append(HiddenRow(fp, by_hash.get(fp), f))
    for entry in allowlist:
        if entry.repo == repo.name and entry.hash not in seen:
            seen.add(entry.hash)
            rows.append(HiddenRow(entry.hash, entry, None))
    return rows


def hidden_count(repo: RepoResult) -> int:
    """Number of hidden findings; a saved scan from an older version has only the count."""
    return len({f.fingerprint(repo.name) for f in repo.hidden}) or repo.allowlisted


def restore(app: RepoDoctorApp, repo: RepoResult, fingerprint: str) -> bool:
    """Returns a hidden finding to the findings: removes the entry from the allowlist."""
    try:
        config = app.store.remove_allow(fingerprint)
    except ConfigError as err:
        app.notify(str(err), severity="error")
        return False
    back = [f for f in repo.hidden if f.fingerprint(repo.name) == fingerprint]
    repo.hidden = [f for f in repo.hidden if f.fingerprint(repo.name) != fingerprint]
    repo.findings = merge_duplicates([*repo.findings, *back])
    repo.allowlisted = max(0, repo.allowlisted - (len(back) or 1))
    if repo.score is not None:
        repo.score = score(repo.findings)
    if not app.roots_override:  # one-off folders: the last scan does not change
        with contextlib.suppress(OSError):
            history.save_last_scan(app.result)
    app.config_changed(config)
    return True


class HiddenScreen(BaseScreen):
    help_context = "hidden"
    BINDINGS = [*BaseScreen.BINDINGS, *bindings("hidden")]

    def __init__(self, path: str) -> None:
        super().__init__()
        self.path = path
        self.rows: list[HiddenRow] = []

    @property
    def rd(self) -> RepoDoctorApp:
        return self.app  # type: ignore[return-value]

    @property
    def repo(self) -> RepoResult | None:
        return self.rd.repo(self.path)

    def compose(self) -> ComposeResult:
        yield TopBar()
        with Vertical(classes="page panel") as page:
            page.border_title = " hidden findings "
            yield Static(id="hidden-note", classes="page-header")
            table: DataTable[str | Text] = DataTable(
                id="hidden", cursor_type="row", zebra_stripes=False
            )
            yield table
            yield Static(id="hidden-detail")
        yield KeyBar([("restore_hidden", "restore finding")])

    def on_mount(self) -> None:
        self.refresh_table()
        self.query_one(DataTable).focus()

    def on_config_changed(self) -> None:
        self.refresh_table()

    def refresh_table(self) -> None:
        app = self.rd
        p = app.palette
        repo = self.repo
        page = self.query_one(".page", Vertical)
        note = self.query_one("#hidden-note", Static)
        table = self.query_one(DataTable)
        row = table.cursor_row
        table.clear(columns=True)
        if repo is None:
            note.update(
                Text("The repo is no longer in the scan results.", style=Style(color=p.muted))
            )
            self.rows = []
            return
        page.border_title = f" hidden findings · {repo.name} "
        self.rows = hidden_rows(repo, app.config.allowlist)
        text = Text(
            "{n} hidden by the allowlist in config.toml. ".format(
                n=count(len(self.rows), "finding", "findings")
            ),
            style=Style(color=p.text, bold=True),
        )
        text.append(
            "They are not counted in the score; the repo is still scanned. "
            "{key} returns the selected finding to the findings.".format(
                key=app.key("restore_hidden")
            ),
            style=Style(color=p.muted),
        )
        if not repo.hidden and repo.allowlisted:
            text.append(
                "\nThe saved scan is from an older version: scan the repo ({key}) to see what is hidden.".format(
                    key=app.key("scan_repo")
                ),
                style=Style(color=p.med),
            )
        note.update(text)
        table.add_columns("", "check", "what", "where", "hidden on", "why")
        for r in self.rows:
            f = r.finding
            mark = (
                Text(f.severity.symbol, style=Style(color=p.severity(f.severity)))
                if f is not None
                else Text("·", style=Style(color=p.dim))
            )
            table.add_row(
                mark,
                r.check,
                _cut(r.what, 60),
                _cut(r.where, 32),
                Text(r.when, style=Style(color=p.muted if r.entry and r.entry.added else p.dim)),
                _cut(r.why, 40),
                key=r.fingerprint,
            )
        if not self.rows:
            table.add_row("", "", "Nothing is hidden in this repo.", "", "", "")
        if self.rows:
            table.move_cursor(row=min(max(row, 0), len(self.rows) - 1))
        self._show_detail()

    @on(DataTable.RowHighlighted)
    def _highlighted(self) -> None:
        self._show_detail()

    def _current(self) -> HiddenRow | None:
        table = self.query_one(DataTable)
        if not self.rows or not 0 <= table.cursor_row < len(self.rows):
            return None
        return self.rows[table.cursor_row]

    def _show_detail(self) -> None:
        p = self.rd.palette
        r = self._current()
        detail = self.query_one("#hidden-detail", Static)
        if r is None:
            detail.update("")
            return
        t = Text()
        for label, value in (
            ("What", r.what),
            ("Where", r.where or "—"),
            ("Check", r.check),
            ("Hidden on", r.when),
            ("Why", r.why),
            ("Fingerprint", r.fingerprint),
        ):
            t.append(f"{label:<12}", style=Style(color=p.muted))
            t.append(f"{value}\n", style=Style(color=p.text))
        detail.update(t)

    def action_restore_hidden(self) -> None:
        repo, r = self.repo, self._current()
        if repo is None or r is None:
            self.notify("Nothing to restore.", severity="warning")
            return
        if restore(self.rd, repo, r.fingerprint):
            self.notify(f"{r.check} restored to findings (removed from the allowlist).")
            self.refresh_table()


def _cut(text: str, width: int) -> str:
    return text if len(text) <= width else text[: width - 1] + "…"
