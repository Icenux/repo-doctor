"""Vzdálená repa: repa na hostinzích bez lokálního klonu a lokální repa bez známého remote."""

from __future__ import annotations

import asyncio
from pathlib import Path
from typing import TYPE_CHECKING

from rich.cells import cell_len
from rich.style import Style
from rich.text import Text
from textual import work
from textual.app import ComposeResult
from textual.containers import Vertical
from textual.widgets import DataTable, Static

from repo_doctor import czech
from repo_doctor.forges import ForgeManager
from repo_doctor.forges.base import ForgeRepo
from repo_doctor.gitwrap import Git, GitError
from repo_doctor.httpclient import HttpError
from repo_doctor.i18n import _
from repo_doctor.sshhelp import explain_ssh_error
from repo_doctor.tui.bindings import bindings
from repo_doctor.tui.screens.base import BaseScreen, deliver, notify_from_thread
from repo_doctor.tui.screens.forms import CloneDialog, CloneRequest
from repo_doctor.tui.util import git_state, home_path
from repo_doctor.tui.widgets.chrome import TopBar
from repo_doctor.tui.widgets.keybar import KeyBar

if TYPE_CHECKING:
    from repo_doctor.tui.app import RepoDoctorApp


class RemoteScreen(BaseScreen):
    help_context = "remote"
    BINDINGS = [*BaseScreen.BINDINGS, *bindings("remote")]

    def __init__(self) -> None:
        super().__init__()
        self.view = "missing"  # missing | orphans
        self.missing: list[tuple[str, ForgeRepo]] = []
        self.errors: list[str] = []
        self.loaded = False
        self.known: dict[str, set[str]] = {}

    @property
    def rd(self) -> RepoDoctorApp:
        return self.app  # type: ignore[return-value]

    def compose(self) -> ComposeResult:
        yield TopBar()
        with Vertical(classes="page panel", id="remote-page"):
            yield Static(id="remote-note", classes="page-header")
            yield DataTable(id="remote", cursor_type="row")
        yield KeyBar(["clone", "remote_view", "remote_refresh"])

    def on_mount(self) -> None:
        self.render_view()
        self.query_one(DataTable).focus()
        self.load()

    def action_remote_refresh(self) -> None:
        self.load()

    def action_remote_view(self) -> None:
        self.view = "orphans" if self.view == "missing" else "missing"
        self.render_view()

    @work(exclusive=True, group="remote-load")
    async def load(self) -> None:
        app = self.rd
        if app.offline:
            self.errors = [
                _("Offline režim – seznam vzdálených rep není k dispozici (O ho vypne).")
            ]
            self.loaded = True
            self.render_view()
            return
        if not app.config.forges:
            self.errors = [
                _("Není připojený žádný hosting – přidej ho na obrazovce Hostingy ({key}).").format(
                    key=self.rd.key("screen_forges")
                )
            ]
            self.loaded = True
            self.render_view()
            return
        self.loaded = False
        self.render_view()
        mgr = await asyncio.to_thread(
            ForgeManager.from_config, app.config, transport=app.forge_transport
        )
        self.errors = [f"{name}: {reason}" for name, reason in mgr.unavailable.items()]
        local: set[tuple[str, str]] = set()
        for repo in app.result.repos:
            if repo.hosting_only:  # kopie v mezipaměti není lokální klon
                continue
            for remote in repo.remotes:
                if remote.forge and remote.owner_path:
                    local.add((remote.forge, remote.owner_path.lower()))
        missing: list[tuple[str, ForgeRepo]] = []
        self.known = {}
        try:
            for name, forge in mgr.forges.items():
                try:
                    repos = await forge.list_repos()
                except HttpError as err:
                    self.errors.append(f"{name}: {err}")
                    continue
                self.known[name] = {r.full_name.lower() for r in repos}
                missing.extend((name, r) for r in repos if (name, r.full_name.lower()) not in local)
        finally:
            await mgr.aclose()
        self.missing = sorted(missing, key=lambda x: (x[0], x[1].full_name.lower()))
        self.loaded = True
        self.render_view()

    def _orphans(self) -> list[tuple[str, str, str]]:
        out = []
        for repo in sorted(self.rd.result.repos, key=lambda r: r.name):
            if repo.hosting_only:
                continue
            if not repo.remotes:
                out.append((repo.name, home_path(repo.path), _("bez remote")))
                continue
            unknown = any(f.check_id == "forge-unknown-remote" for f in repo.findings)
            for remote in repo.remotes:
                listing = self.known.get(remote.forge or "")
                if unknown or (
                    listing is not None
                    and remote.owner_path
                    and remote.owner_path.lower() not in listing
                ):
                    out.append(
                        (
                            repo.name,
                            home_path(repo.path),
                            _("{forge}: {owner_path} hosting nezná").format(
                                forge=remote.forge, owner_path=remote.owner_path
                            ),
                        )
                    )
                    break
        return out

    def render_view(self) -> None:
        if not self.is_attached:  # seznam doběhl až po zavření obrazovky – není co kreslit
            return
        p = self.rd.palette
        page = self.query_one("#remote-page")
        table = self.query_one(DataTable)
        row = table.cursor_row
        table.clear(columns=True)
        note = Text()
        if self.view == "missing":
            page.border_title = _(" vzdálená repa · na hostingu bez lokálního klonu ")
            # sloupec „stav“ byl skoro vždy prázdný (#285): archiv a fork jsou štítek u názvu
            table.add_columns("hosting", _("repozitář"), _("viditelnost"), _("popis"))
            if not self.loaded:
                note.append(_("Načítám seznam repozitářů z hostingů…"), style=Style(color=p.muted))
            rows: list[tuple[str, Text, Text]] = []
            for name, repo in self.missing:
                vis = (
                    Text(_("◉ veřejné"), style=Style(color=p.high))
                    if not repo.private
                    else Text(_("○ privátní"), style=Style(color=p.muted))
                )
                label = Text(repo.full_name)
                tag = _("archiv") if repo.archived else ("fork" if repo.fork else "")
                if tag:
                    label.append(f" · {tag}", style=Style(color=p.muted))
                rows.append((name, label, vis))
            # popis dostane zbytek šířky řádku a když se nevejde, zkrátí se výpustkou (#285)
            desc_w = self._desc_width(rows)
            for (name, label, vis), (_forge, repo) in zip(rows, self.missing, strict=True):
                desc = Text(repo.description, style=Style(color=p.muted))
                desc.truncate(desc_w, overflow="ellipsis")
                table.add_row(name, label, vis, desc)
            if self.loaded and not self.missing and not self.errors:
                note.append(
                    _("Všechna repa z hostingů mají lokální klon. ✓"), style=Style(color=p.ok)
                )
            elif self.missing:
                note.append(
                    _("{repos} bez lokálního klonu · c naklonuje vybrané · v přepne pohled").format(
                        repos=czech.repositories(len(self.missing))
                    ),
                    style=Style(color=p.muted),
                )
        else:
            page.border_title = _(" vzdálená repa · lokální bez (známého) remote ")
            table.add_columns(_("repozitář"), _("cesta"), _("problém"), "git")
            orphans = self._orphans()
            for name, path, problem in orphans:
                local = next((r for r in self.rd.result.repos if r.name == name), None)
                table.add_row(
                    name,
                    path,
                    Text(problem, style=Style(color=p.med)),
                    git_state(local) if local else "",
                )
            note.append(
                _(
                    "{len} lokálních rep bez zálohy nebo s remote, který hosting nezná · v přepne pohled"
                ).format(len=len(orphans)),
                style=Style(color=p.muted),
            )
        if table.row_count:  # překreslení (načtení, změna šířky) kurzor nepřesune
            table.move_cursor(row=min(row, table.row_count - 1))
        for err in self.errors:
            note.append(f"\n! {err}", style=Style(color=p.med))
        self.query_one("#remote-note", Static).update(note)

    def _desc_width(self, rows: list[tuple[str, Text, Text]]) -> int:
        """Kolik buněk zbývá na popis: šířka tabulky bez ostatních sloupců (každý má po
        jedné buňce odsazení z obou stran) a bez místa pro svislý posuvník."""
        table = self.query_one(DataTable)
        width = table.size.width or self.app.size.width - 4  # panel: rámeček a odsazení
        columns = [
            ["hosting", *(r[0] for r in rows)],
            [_("repozitář"), *(r[1].plain for r in rows)],
            [_("viditelnost"), *(r[2].plain for r in rows)],
        ]
        used = sum(max(cell_len(c) for c in col) + 2 for col in columns)
        return max(10, width - used - 2 - 2)

    def on_resize(self) -> None:
        self.render_view()

    def action_clone(self) -> None:
        if self.view != "missing" or not self.missing:
            self.notify(
                _("Vyber repo v pohledu „na hostingu bez lokálního klonu“."), severity="warning"
            )
            return
        roots = [r for r in self.rd.config.roots if r.enabled]
        if not roots:
            self.notify(
                _("Není nastavená žádná sledovaná složka ({key}).").format(
                    key=self.rd.key("screen_folders")
                ),
                severity="warning",
            )
            return
        row = self.query_one(DataTable).cursor_row
        name, repo = self.missing[min(row, len(self.missing) - 1)]
        forge = self.rd.config.forge(name)
        protocol = forge.clone_protocol if forge else "ssh"

        def done(req: CloneRequest | None) -> None:
            if req is not None:
                self.do_clone(req, name, repo)

        self.app.push_screen(CloneDialog(repo, roots, protocol), done)

    @work(thread=True, group="clone")
    def do_clone(self, req: CloneRequest, forge: str, repo: ForgeRepo) -> None:
        notify_from_thread(self, _("Klonuji {full_name}…").format(full_name=repo.full_name))
        try:
            Git.clone(req.url, req.dest)
        except (GitError, FileExistsError) as err:
            if isinstance(err, GitError):
                hint = explain_ssh_error(err.stderr, req.url)
                msg = (
                    _("{hint}\n(git: {v})").format(hint=hint, v=err.stderr[:200])
                    if hint
                    else err.stderr
                )
            else:
                msg = str(err)
            notify_from_thread(
                self, _("Klon selhal: {msg}").format(msg=msg), severity="error", timeout=10
            )
            return
        deliver(self, self._cloned, req.dest, forge, repo, closed=self._report_cloned)

    def _cloned(self, dest: Path, forge: str, repo: ForgeRepo) -> None:
        self.missing = [
            (f, r) for f, r in self.missing if not (f == forge and r.full_name == repo.full_name)
        ]
        self.render_view()
        self._report_cloned(dest, forge, repo)

    def _report_cloned(self, dest: Path, forge: str, repo: ForgeRepo) -> None:
        """Hotový klon – oznámí se i po zavření obrazovky."""
        self.notify(
            _("Naklonováno do {home_path}. {key} spustí sken.").format(
                home_path=home_path(str(dest)), key=self.rd.key("scan_all")
            )
        )
