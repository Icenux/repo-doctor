"""Stránka Odeslání oprav: push, PR/MR, merge na hostingu, lokální merge a stav CI.

Stránka (`PublishScreen`) ukazuje, kde je opravná větev na cestě ven, včetně jednotlivých kontrol
CI pull requestu – bez doběhlé zelené CI se nemá mergovat. Každý krok je samostatná akce: v pozadí se připraví náhled (`publish.plan_*`, nic nemění),
ukáže se v potvrzovacím dialogu s výchozí volbou „Zrušit“ a teprve po potvrzení se provede
(`publish.apply_*`, který stav před zápisem ověří znovu).
"""

from __future__ import annotations

import asyncio
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from datetime import UTC, datetime
from functools import partial
from pathlib import Path
from typing import TYPE_CHECKING, Any, Literal

from rich.style import Style
from rich.text import Text
from textual import on, work
from textual.app import ComposeResult
from textual.containers import Horizontal, ScrollableContainer, Vertical, VerticalScroll
from textual.events import Resize
from textual.screen import Screen
from textual.timer import Timer
from textual.widgets import DataTable, Static

from repo_doctor import czech, publish
from repo_doctor.config import Config
from repo_doctor.forges.base import CIJob, CIState, PullRequestInfo
from repo_doctor.gitwrap import Git, GitError
from repo_doctor.i18n import N_, _
from repo_doctor.sync import kept_note, restored_note
from repo_doctor.tui import publish_view as pv
from repo_doctor.tui.bindings import bindings
from repo_doctor.tui.screens.base import (
    BaseScreen,
    RepoChromeMixin,
    deliver,
    notify_from_thread,
)
from repo_doctor.tui.screens.dialogs import ConfirmDialog
from repo_doctor.tui.util import open_url, printable
from repo_doctor.tui.widgets.chrome import TopBar
from repo_doctor.tui.widgets.keybar import KeyBar
from repo_doctor.tui.widgets.pipeline import PipelineView, elapsed, fit

if TYPE_CHECKING:
    from repo_doctor.tui.app import RepoDoctorApp, StatusMessage

Kind = Literal["push", "push_default", "pr", "merge", "merge_local"]
MAX_PREVIEW_LINES = 14
REFRESH_SECONDS = 20  # dokud CI běží, stránka se sama obnovuje


@dataclass
class Prepared:
    """Připravený krok: náhled pro dialog a funkce, která ho provede (běží ve vlákně)."""

    title: str
    body: Text
    confirm_label: str
    done_title: str
    run: Callable[[], str]  # vrací zprávu o výsledku


class Blocked(Exception):
    """Krok je připravený, ale něco mu brání (např. běžící CI) – ukáže se jako upozornění."""


class PublishFlow:
    def __init__(
        self, screen: Screen[None], path: str, on_done: Callable[[], None] | None = None
    ) -> None:
        self.screen = screen
        self.path = path
        self.on_done = on_done  # po dokončení kroku (úspěšném i ne) – např. obnovení stavu

    @property
    def rd(self) -> RepoDoctorApp:
        return self.screen.app  # type: ignore[return-value]

    # ------------------------------------------------------------------ spuštění
    def start(self, kind: Kind) -> None:
        self.screen.run_worker(
            partial(self._prepare, kind), thread=True, exclusive=True, group="publish"
        )

    def _call(self, fn: Callable[..., object], *args: object, **kwargs: Any) -> None:
        """Z vlákna: krok na stránce (potvrzení, obnovení) – po zavření stránky se nedělá."""
        deliver(self.screen, fn, *args, **kwargs)

    def _tell(self, message: str, **kwargs: Any) -> None:
        """Z vlákna: hláška o výsledku – dojde i po zavření stránky."""
        notify_from_thread(self.screen, message, **kwargs)

    def _prepare(self, kind: Kind) -> None:
        config, git = self.rd.config, Git(Path(self.path))
        try:
            prepared = {
                "push": partial(self._push, git, config, default=False),
                "push_default": partial(self._push, git, config, default=True),
                "pr": partial(self._pr, git, config),
                "merge": partial(self._merge, git, config),
                "merge_local": partial(self._merge_local, git, config),
            }[kind]()
        except Blocked as err:
            self._tell(
                str(err),
                title=_("Merge zatím nejde"),
                severity="warning",
                timeout=15,
            )
            return
        except publish.PublishRefused as err:
            self._tell(
                str(err),
                title=_("Odeslání nejde"),
                severity="warning",
                timeout=15,
            )
            return
        except (GitError, OSError) as err:
            self._tell(str(err), title=_("Odeslání selhalo"), severity="error")
            return
        self._call(self._confirm, prepared)

    def _confirm(self, prepared: Prepared) -> None:
        def decided(ok: bool | None) -> None:
            if ok:
                self.screen.run_worker(
                    partial(self._run, prepared), thread=True, exclusive=True, group="publish-run"
                )
            else:
                self.screen.notify(_("Zrušeno – nic se nezměnilo."))

        self.screen.app.push_screen(
            ConfirmDialog(prepared.title, prepared.body, confirm_label=prepared.confirm_label),
            decided,
        )

    def _run(self, prepared: Prepared) -> None:
        try:
            message = prepared.run()
        except publish.PublishRefused as err:
            self._tell(
                str(err), title=_("Odeslání se nepovedlo"), severity="error",
                timeout=20,
            )  # fmt: skip
            return
        except (GitError, OSError) as err:
            self._tell(str(err), title=_("Odeslání selhalo"), severity="error")
            return
        finally:
            if self.on_done is not None:
                self._call(self.on_done)
        self._tell(message, title=prepared.done_title, timeout=20)

    # ------------------------------------------------------------------ kroky
    def _text(self, *parts: str) -> Text:
        return Text("\n".join(parts), style=Style(color=self.rd.palette.text))

    def _commit_lines(self, commits: list[publish.CommitInfo]) -> str:
        lines = [f"  {c.short} {c.subject}" for c in commits[:MAX_PREVIEW_LINES]]
        if len(commits) > MAX_PREVIEW_LINES:
            lines.append("  " + czech.more(len(commits) - MAX_PREVIEW_LINES))
        return "\n".join(lines)

    def _hosting[T](
        self, git: Git, config: Config, work: Callable[[publish.Hosting], Awaitable[T]]
    ) -> T:
        transport = self.rd.forge_transport
        return asyncio.run(publish.with_hosting(git, config, work, transport=transport))

    def _push(self, git: Git, config: Config, *, default: bool) -> Prepared:
        plan = publish.plan_push(git, config, default=default)
        body = self._text(
            "",
            _("Pošle větev {branch} na {remote} ({url}), {commits}:").format(
                branch=plan.branch,
                remote=plan.remote,
                url=plan.remote_url,
                commits=czech.commits(len(plan.commits)),
            ),
            self._commit_lines(plan.commits),
            "",
            _("Jen tahle jedna větev, nikdy force ani tagy. Nové commity jsou zkontrolované na tajemství."),
        )  # fmt: skip

        def run() -> str:
            publish.apply_push(git, plan, config)
            return _("Odesláno: {branch} → {remote}.").format(
                branch=plan.branch, remote=plan.remote
            )

        return Prepared(_("Poslat větev (push)"), body, _("Poslat"), _("Push hotový"), run)

    def _pr(self, git: Git, config: Config) -> Prepared:
        async def plan_it(hosting: publish.Hosting) -> publish.PRPlan:
            return await publish.plan_pr(git, hosting, config)

        plan = self._hosting(git, config, plan_it)
        preview = plan.body.splitlines()
        if len(preview) > MAX_PREVIEW_LINES:
            preview = [*preview[:MAX_PREVIEW_LINES], "…"]
        body = self._text(
            "",
            _("PR na {forge} ({owner_path}): {head} → {base}").format(
                forge=plan.forge, owner_path=plan.owner_path, head=plan.branch, base=plan.base
            ),
            "",
            plan.title,
            "",
            *preview,
        )

        def run() -> str:
            async def apply_it(hosting: publish.Hosting) -> PullRequestInfo:
                return await publish.apply_pr(git, hosting, config, plan)

            pr = self._hosting(git, config, apply_it)
            return _("Vytvořen PR #{number}: {url}").format(number=pr.number, url=pr.url)

        return Prepared(_("Vytvořit PR/MR"), body, _("Vytvořit"), _("PR vytvořen"), run)

    def _merge(self, git: Git, config: Config) -> Prepared:
        async def plan_it(hosting: publish.Hosting) -> publish.MergePlan:
            return await publish.plan_merge(git, hosting, config)

        plan = self._hosting(git, config, plan_it)
        head = _("PR #{number} {title}\n{url}\nCI: {ci} · metoda: {method}").format(
            number=plan.pr.number,
            title=plan.pr.title,
            url=plan.pr.url,
            ci=plan.ci.state,
            method=plan.method or _("výchozí hostingu"),
        )
        if not plan.ready:
            raise Blocked(head + "\n" + "\n".join(f"✗ {b}" for b in plan.blockers))
        body = self._text(
            "",
            head,
            "",
            _(
                "CI je zelená a hosting hlásí, že jde mergnout. Merge změní výchozí větev na hostingu. repo-doctor ho nevrací, jde vrátit jen revert commitem."
            ),
        )

        def run() -> str:
            async def apply_it(hosting: publish.Hosting) -> PullRequestInfo:
                return await publish.apply_merge(git, hosting, config, plan)

            done = self._hosting(git, config, apply_it)
            if done.state != "merged":
                return _("Hosting merge přijal, PR zatím není mergnutý: {url}").format(url=done.url)
            return _("PR #{number} mergnut. Změny stáhneš v Synchronizaci ({key}).").format(
                number=done.number, key=self.rd.key("screen_sync")
            )

        return Prepared(_("Mergnout PR"), body, _("Mergnout"), _("Merge hotový"), run)

    def _merge_local(self, git: Git, config: Config) -> Prepared:
        plan = publish.plan_merge_local(git, config)
        tree = (
            _("Změní se {files} v pracovním stromě.").format(files=czech.files(len(plan.files)))
            if plan.checked_out
            else _("Pracovní strom se nezmění (větev {target} není checkoutnutá).").format(
                target=plan.target
            )
        )
        body = self._text(
            "",
            _("Posune {target} na {branch} (jen fast-forward, bez merge commitu), {commits}:").format(
                target=plan.target, branch=plan.branch, commits=czech.commits(len(plan.commits))
            ),
            self._commit_lines(plan.commits),
            "",
            tree + " " + _("Nic se nepushne."),
            *(["", kept_note(plan.kept)] if plan.kept else []),
        )  # fmt: skip

        def run() -> str:
            done = publish.apply_merge_local(git, config, plan)
            msg = _("{target} posunuta na {branch}. Chceš ji poslat? Klávesa {key}.").format(
                target=plan.target, branch=plan.branch, key=self.rd.key("publish_push_default")
            )
            return msg + ("\n" + restored_note(done.restored) if done.restored else "")

        return Prepared(_("Lokální merge"), body, _("Mergnout"), _("Merge hotový"), run)


# ---------------------------------------------------------------------------- stránka

CI_MARKS: dict[CIState, str] = {
    "success": "✓",
    "failure": "✗",
    "pending": "…",
    "none": "–",
    "unknown": "?",
}
CARD_ROWS = 6  # rámeček, titulek, dva řádky podrobností, klávesa
TWO_ROWS_BELOW = 130  # užší terminál: karty kroků ve dvou řadách (#220)


class PublishScreen(RepoChromeMixin, BaseScreen):
    """Cesta opravné větve ven (push → PR → CI → merge → sync) jako karty kroků (#218)."""

    help_context = "publish"
    crumb_label = N_("Odeslání oprav")
    BINDINGS = [*BaseScreen.BINDINGS, *bindings("publish")]

    def __init__(self, path: str) -> None:
        super().__init__()
        self.path = path
        self.status: publish.PublishStatus | None = None
        self.show_pipeline = False
        self.expanded: set[tuple[str, str]] = set()  # rozbalené joby v tabulce CI
        self.flow = PublishFlow(self, path, on_done=self.refresh_status)
        self._timer: Timer | None = None

    @property
    def rd(self) -> RepoDoctorApp:
        return self.app  # type: ignore[return-value]

    def compose(self) -> ComposeResult:
        yield TopBar()
        with Vertical(classes="page panel") as page:
            page.border_title = _(" odeslání oprav ")
            yield Static(id="pub-head", classes="page-header")
            yield Static(id="pub-steps")
            with Horizontal(id="pub-body"):
                with Vertical(id="pub-left"):
                    yield Static(id="pub-ci-title")
                    table: DataTable[str | Text] = DataTable(id="pub-ci", cursor_type="row")
                    yield table
                    with ScrollableContainer(id="pub-pipe-scroll"):
                        yield PipelineView(id="pub-pipe")
                    yield Static(id="pub-note")
                with VerticalScroll(id="pub-side"):
                    yield Static(id="pub-next")
        yield KeyBar(self._keys())

    def on_mount(self) -> None:
        repo = self.rd.repo(self.path)
        name = repo.name if repo is not None else Path(self.path).name
        self.query_one("#pub-head", Static).update(
            Text(name, style=Style(color=self.rd.palette.accent, bold=True))
        )
        self.query_one("#pub-steps", Static).update(
            Text(_("Zjišťuji stav…"), style=Style(color=self.rd.palette.muted))
        )
        self.query_one("#pub-pipe-scroll").display = False
        self.refresh_status()
        self.query_one(DataTable).focus()

    def on_unmount(self) -> None:
        if self._timer is not None:
            self._timer.stop()

    def on_resize(self, event: Resize) -> None:
        if self.status is not None:
            self._render_cards(self.status)

    # ------------------------------------------------------------------ načtení stavu
    def refresh_status(self) -> None:
        if self._timer is not None:
            self._timer.stop()
            self._timer = None
        self.load()

    @work(thread=True, exclusive=True, group="publish-status")
    def load(self) -> None:
        git, rd = Git(Path(self.path)), self.rd
        try:
            status = asyncio.run(
                publish.publish_status(
                    git, rd.config, online=not rd.offline, transport=rd.forge_transport
                )
            )
        except (GitError, OSError) as err:
            status = publish.PublishStatus(local_note=str(err))
        deliver(self, self._loaded, status, closed=self._remember)

    def _remember(self, status: publish.PublishStatus) -> None:
        """Stav, který doběhl po zavření stránky, se jen zapamatuje (pro přehled)."""
        self.status = status
        self.rd.remember_publish(self.path, status)

    def _loaded(self, status: publish.PublishStatus) -> None:
        self._remember(status)
        self.set_progress(status)
        self.render_status()
        if status.ci is not None and status.ci.state == "pending":
            self._timer = self.set_timer(REFRESH_SECONDS, self.refresh_status)
        self.rd.refresh_chrome()

    def status_default(self) -> StatusMessage | None:
        from repo_doctor.tui.app import StatusMessage

        text = pv.status_text(self.status, REFRESH_SECONDS) if self.status else ""
        return StatusMessage(text, "progress") if text else None

    # ------------------------------------------------------------------ vykreslení
    def _ci_color(self, state: CIState) -> str:
        p = self.rd.palette
        return {
            "success": p.ok,
            "failure": p.high,
            "pending": p.med,
            "none": p.dim,
            "unknown": p.med,
        }[state]

    def _state_color(self, state: pv.State) -> str:
        p = self.rd.palette
        return {"done": p.ok, "current": p.med, "todo": p.muted, "fail": p.high, "off": p.dim}[
            state
        ]

    def render_status(self) -> None:
        st = self.status
        if st is None:
            return
        p = self.rd.palette
        repo = self.rd.repo(self.path)
        name = repo.name if repo is not None else Path(self.path).name
        title = Text(name, style=Style(color=p.accent, bold=True))
        if st.branch:
            title.append(_("   CESTA VĚTVE · "), style=Style(color=p.muted))
            title.append(st.branch, style=Style(color=p.text, bold=True))
            title.append(
                f" · {czech.commits(len(st.commits))}" + (f" → {st.remote}" if st.remote else ""),
                style=Style(color=p.muted),
            )
        elif st.local_note:
            title.append(f"   {printable(st.local_note)}", style=Style(color=p.muted))
        self.query_one("#pub-head", Static).update(title)
        self._render_cards(st)
        self._fill_ci(st if st.branch else None)
        self._note(st)
        self._render_side(st)
        self.query_one(KeyBar).set_items(self._keys(), primary=self._primary())

    def _render_cards(self, st: publish.PublishStatus) -> None:
        """Pět karet vedle sebe; aktuální krok má zvýrazněný rámeček."""
        items = pv.cards(st) if st.branch else []
        widget = self.query_one("#pub-steps", Static)
        if not items:
            widget.update(Text(""))
            return
        now = pv.current(items)
        total = max(50, (widget.size.width or self.app.size.width - 4) - 1)
        gap = 1
        # užší terminál (#220): karty ve dvou řadách (3 + 2), ať se texty nesekají
        per_row = len(items) if self.app.size.width > TWO_ROWS_BELOW else 3
        w = max(10, (total - gap * (per_row - 1)) // per_row)
        out: list[Text] = []
        for start in range(0, len(items), per_row):
            out += self._card_row(items[start : start + per_row], start, now, w, gap)
        widget.update(Text("\n").join(out))

    def _card_row(
        self, items: list[pv.Card], start: int, now: int | None, w: int, gap: int
    ) -> list[Text]:
        p = self.rd.palette
        rows = [Text() for _ in range(CARD_ROWS)]
        for i, card in enumerate(items, start):
            color = self._state_color(card.state)
            if i == now:
                border = Style(color=p.high if card.state == "fail" else p.accent, bold=True)
            else:
                border = Style(color=p.dim)
            inner = w - 4
            body: list[Text] = [
                Text.assemble(
                    (f"{pv.MARKS[card.state]} ", Style(color=color, bold=True)),
                    (fit(f"{i + 1} {card.title}", inner - 2), Style(color=p.text, bold=True)),
                ),
                Text(fit(printable(card.detail), inner), style=Style(color=p.text)),
                Text(fit(printable(card.detail2), inner), style=Style(color=p.muted)),
            ]
            hint = Text()
            if card.action:
                hint.append(
                    fit(self.rd.key(card.action), inner), style=Style(color=p.accent, bold=True)
                )
                hint.append(
                    fit(f" {card.action_label}", max(0, inner - len(hint))),
                    style=Style(color=p.muted),
                )
            body.append(hint)
            sep = " " * gap if i > start else ""
            rows[0].append(sep + "╭" + "─" * (w - 2) + "╮", style=border)
            for r, line in enumerate(body, 1):
                rows[r].append(sep + "│ ", style=border)
                line.truncate(inner, pad=True)
                rows[r].append_text(line)
                rows[r].append(" │", style=border)
            rows[-1].append(sep + "╰" + "─" * (w - 2) + "╯", style=border)
        return rows

    def _render_side(self, st: publish.PublishStatus) -> None:
        p = self.rd.palette
        t = Text()
        for i, (head, text) in enumerate(pv.next_step(st, self.rd.key)):
            if i:
                t.append("\n")
            t.append(head + "\n", style=Style(color=p.accent, bold=True))
            # texty jsou naše, jen s vloženými údaji z hostingu – řádky zachovat
            t.append("\n".join(map(printable, text.split("\n"))) + "\n", style=Style(color=p.text))
        events = pv.timeline(st)
        if events:
            t.append(_("\nCO SE UŽ STALO\n"), style=Style(color=p.accent, bold=True))
            for when, state, text in events:
                t.append(f"{when or '  –  ':<7}", style=Style(color=p.muted))
                t.append(f"{pv.MARKS[state]} ", style=Style(color=self._state_color(state)))
                t.append(
                    printable(text) + "\n",
                    style=Style(color=p.text if state in ("done", "fail") else p.muted),
                )
        self.query_one("#pub-next", Static).update(t)

    def _keys(self) -> list[str | tuple[str, str]]:
        """Patička podle stavu: jen kroky, které teď dávají smysl (#218)."""
        st = self.status
        pr = st.pr if st is not None else None
        merged = pr is not None and pr.state == "merged"
        keys: list[str | tuple[str, str]] = []
        if merged:
            keys.append(("screen_sync", _("synchronizace")))
        if st is not None and st.branch:
            if st.pushed is False:
                keys.append(("publish_push", _("push")))
            if st.pushed and pr is None and not st.hosting_note:
                keys.append(("publish_pr", _("PR/MR")))
        if pr is not None:
            keys.append(("publish_open_web", _("otevřít PR na webu")))
        local_only = st is not None and st.local_only  # bez remote jen lokální merge (#230)
        if not merged:
            if pr is not None:
                keys.append(("publish_merge", _("merge")))
            if not local_only:
                keys.append(("publish_auto", _("automaticky")))
        if st is None or st.can_merge_local:
            keys.append(("publish_merge_local", _("lokální merge")))
        if st is not None and st.default_ahead and not local_only:
            keys.append(("publish_push_default", _("push výchozí")))
        keys.append(("publish_refresh", _("obnovit")))
        if st is not None and st.ci is not None:
            keys.append(("publish_view", _("tabulka") if self.show_pipeline else _("graf jobů")))
        return keys

    def _primary(self) -> str | None:
        st = self.status
        if st is None or not st.branch:
            return None
        items = pv.cards(st)
        now = pv.current(items)
        return items[now].action or None if now is not None else None

    def _fill_ci(self, st: publish.PublishStatus | None) -> None:
        p = self.rd.palette
        title = self.query_one("#pub-ci-title", Static)
        table = self.query_one(DataTable)
        cursor = table.cursor_row
        table.clear(columns=True)
        ci = st.ci if st is not None else None
        empty = ""
        if ci is None:
            empty = _("Bez PR/MR není co sledovat.")
        elif not ci.jobs:
            empty = (
                _("Průběh CI nejde zobrazit: {why}").format(why=ci.note)
                if ci.note
                else _("CI pro tento commit nemá žádné joby Actions.")
            )
        self.query_one(PipelineView).set_jobs(ci.jobs if ci else [], empty)
        if st is None or ci is None:
            title.update("")
            table.display = False
            return
        table.display = not self.show_pipeline
        if table.display and self.focused is None:
            table.focus()  # schovaná tabulka fokus ztratila
        title.update(Text(" " + pv.ci_title(st), style=Style(color=p.accent, bold=True)))
        table.add_columns(_("STAV"), _("KONTROLA"), _("TRVÁNÍ"), _("POZNÁMKA"))
        now = datetime.now(UTC)  # trvání běžících jobů – skutečný čas, jako graf jobů
        if ci.jobs:
            for i, job in enumerate(ci.jobs):
                self._job_rows(table, i, job, now)
        else:
            for check in ci.checks:
                mark, label = pv.CHECK_LABELS[check.state]
                table.add_row(
                    Text(f"{mark} {_(label)}", style=Style(color=self._ci_color(check.state))),
                    printable(check.name),
                    "",
                    Text(printable(check.url), style=Style(color=p.muted)),
                    key=check.url or check.name,
                )
            if not ci.checks:
                table.add_row(
                    "",
                    Text(_("hosting nehlásí jednotlivé kontroly"), style=Style(color=p.muted)),
                    "",
                    "",
                )
        if cursor and cursor < table.row_count:
            table.move_cursor(row=cursor)

    def _job_rows(self, table: DataTable[str | Text], i: int, job: CIJob, clock: datetime) -> None:
        p = self.rd.palette
        mark, label = pv.JOB_LABELS[job.state]
        color = {
            "success": p.ok,
            "failure": p.high,
            "running": p.med,
            "queued": p.muted,
            "skipped": p.dim,
            "cancelled": p.dim,
        }[job.state]
        open_ = (job.workflow, job.name) in self.expanded
        name = Text(printable(job.name), style=Style(color=p.text))
        if job.steps:
            name.append(" ▾" if open_ else " ▸", style=Style(color=p.muted))
        table.add_row(
            Text(f"{mark} {_(label)}", style=Style(color=color)),
            name,
            Text(elapsed(job.started, job.completed, clock), style=Style(color=p.muted)),
            Text(printable(pv.job_note(job)), style=Style(color=p.muted)),
            key=f"job:{i}",
        )
        if not open_:
            return
        step_colors = {
            "success": p.ok,
            "failure": p.high,
            "running": p.med,
            "queued": p.muted,
            "skipped": p.dim,
            "cancelled": p.dim,
        }
        for j, step in enumerate(job.steps):
            smark, _slabel = pv.JOB_LABELS[step.state]
            table.add_row(
                Text("  │", style=Style(color=p.dim)),
                Text.assemble(
                    (f"{smark} ", Style(color=step_colors[step.state])),
                    (printable(step.name), Style(color=p.text)),
                ),
                Text(
                    elapsed(step.started, step.completed, clock) or "–", style=Style(color=p.muted)
                ),
                "",
                key=f"step:{i}:{j}",
            )

    def _note(self, st: publish.PublishStatus) -> None:
        parts: list[str] = []
        ci = st.ci
        if ci is not None:
            if ci.note:
                parts.append(printable(ci.note))
            if ci.jobs:
                parts.append(
                    _("⏎ rozbalí kroky jobu, {key} otevře job na webu.").format(
                        key=self.rd.key("publish_open_web")
                    )
                )
        if st.hosting_note:
            parts.append(printable(st.hosting_note))
        self.query_one("#pub-note", Static).update(
            Text(" " + " ".join(parts) if parts else "", style=Style(color=self.rd.palette.muted))
        )

    # ------------------------------------------------------------------ akce
    def _row_job(self, key: str) -> CIJob | None:
        ci = self.status.ci if self.status else None
        if ci is None or not key.startswith(("job:", "step:")):
            return None
        i = int(key.split(":")[1])
        return ci.jobs[i] if i < len(ci.jobs) else None

    @on(DataTable.RowSelected)
    def _open_check(self, event: DataTable.RowSelected) -> None:
        key = str(event.row_key.value or "")
        job = self._row_job(key)
        if job is not None:
            if job.steps and key.startswith("job:"):
                self.expanded ^= {(job.workflow, job.name)}
                if self.status is not None:
                    self._fill_ci(self.status)
            return
        if key.startswith(("https://", "http://")) and not open_url(key):
            self.notify(_("xdg-open není k dispozici: {web_url}").format(web_url=key))

    def action_publish_push(self) -> None:
        self.flow.start("push")

    def action_publish_push_default(self) -> None:
        self.flow.start("push_default")

    def action_publish_pr(self) -> None:
        self.flow.start("pr")

    def action_publish_merge(self) -> None:
        self.flow.start("merge")

    def action_publish_merge_local(self) -> None:
        self.flow.start("merge_local")

    def action_publish_auto(self) -> None:
        """Dotáhne opravnou větev na pozadí: chybějící push a PR, čekání na CI, merge po zelené CI."""
        runner = self.rd.workflows
        if self.status is not None and self.status.local_only:
            self.notify(
                _(
                    "Repo nemá remote – push, PR ani merge na hostingu nejdou. Zbývá lokální merge ({key})."
                ).format(key=self.rd.key("publish_merge_local")),
                severity="warning",
            )
            return
        if runner.active(self.path):
            self.notify(
                _("Workflow tohoto repa už běží – průběh je v bloku Běží a čeká na Dashboardu."),
                severity="warning",
            )
            return
        body = Text(
            _(
                "\nNa pozadí se dokončí to, co ještě chybí: push opravné větve, pull request,\nčekání na CI a po ZELENÉ CI merge na hostingu (repo-doctor ho nevrací, jde vrátit jen revert commitem).\n\nPři chybě CI se workflow zastaví a upozorní tě v bloku Běží a čeká na Dashboardu.\n"
            ),
            style=Style(color=self.rd.palette.text),
        )

        def decided(ok: bool | None) -> None:
            if not ok:
                self.notify(_("Zrušeno – nic se nezměnilo."))
            elif runner.start_publish(self.path):
                self.notify(
                    _("Workflow běží na pozadí. Průběh je v bloku Běží a čeká na Dashboardu."),
                    title=_("Odeslání"),
                )

        self.app.push_screen(
            ConfirmDialog(_("Dokončit automaticky"), body, confirm_label=_("Spustit workflow")),
            decided,
        )

    def action_publish_refresh(self) -> None:
        self.refresh_status()

    def action_publish_open_web(self) -> None:
        if self.show_pipeline:
            job = self.query_one(PipelineView).selected_job
        else:
            table = self.query_one(DataTable)
            row = (
                table.coordinate_to_cell_key(table.cursor_coordinate).row_key.value
                if table.row_count
                else None
            )
            job = self._row_job(str(row or ""))
        pr = self.status.pr if self.status else None
        url = job.url if job is not None and job.url else pr.url if pr is not None else ""
        if not url.startswith(("https://", "http://")):
            self.notify(_("Zatím není žádný PR/MR."), severity="warning")
        elif not open_url(url):
            self.notify(_("xdg-open není k dispozici: {web_url}").format(web_url=url))

    def action_publish_view(self) -> None:
        """Přepne tabulku kontrol a graf průběhu CI (jako na GitHub Actions)."""
        self.show_pipeline = not self.show_pipeline
        self.query_one(DataTable).display = not self.show_pipeline
        self.query_one("#pub-ci-title").display = not self.show_pipeline
        self.query_one("#pub-pipe-scroll").display = self.show_pipeline
        (self.query_one(PipelineView) if self.show_pipeline else self.query_one(DataTable)).focus()
        self.query_one(KeyBar).set_items(self._keys(), primary=self._primary())

    def action_publish_steps(self) -> None:
        if self.show_pipeline:
            self.query_one(PipelineView).toggle()
