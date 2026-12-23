"""Treatment: choosing fixes (the prescription), a coloured diff preview and confirmation."""

from __future__ import annotations

import contextlib
import textwrap
from datetime import date
from pathlib import Path
from typing import TYPE_CHECKING

from rich.style import Style
from rich.text import Text
from textual import on, work
from textual.app import ComposeResult
from textual.binding import Binding
from textual.containers import Horizontal, Vertical, VerticalScroll
from textual.events import Resize
from textual.widgets import OptionList, Static
from textual.widgets.option_list import Option

from repo_doctor.checkdocs import left_steps
from repo_doctor.checkdocs import load as load_doc
from repo_doctor.checks.base import RepoContext
from repo_doctor.config import ConfigError, effective_for_repo, load_repo_overrides
from repo_doctor.fixes import (
    ApplyResult,
    Blocked,
    FixRefused,
    apply,
    branch_name,
    plan_all,
    unchanged_note,
    would_commit,
)
from repo_doctor.gitwrap import Git, GitError
from repo_doctor.models import Patch, RepoResult, Severity, decode_blob
from repo_doctor.tui.bindings import bindings
from repo_doctor.tui.screens.base import (
    BaseScreen,
    RepoChromeMixin,
    deliver,
    notify_from_thread,
)
from repo_doctor.tui.screens.dialogs import ConfirmDialog
from repo_doctor.tui.theme import Palette
from repo_doctor.tui.widgets.chrome import TopBar
from repo_doctor.tui.widgets.keybar import KeyBar
from repo_doctor.tui.widgets.panel import split_title
from repo_doctor.words import count

if TYPE_CHECKING:
    from repo_doctor.tui.app import RepoDoctorApp, StatusMessage

FILES_SHOWN = 3


def diff_text(diff: str, p: Palette, width: int) -> Text:
    t = Text()
    for raw in diff.splitlines():
        line = raw.ljust(max(width, len(raw)))
        if raw.startswith(("+++", "---")):
            style = Style(color=p.muted)
        elif raw.startswith("+"):
            style = Style(color=p.ok, bgcolor=p.diff_add)
        elif raw.startswith("-"):
            style = Style(color=p.high, bgcolor=p.diff_del)
        elif raw.startswith("@@"):
            style = Style(color=p.accent)
        else:
            style = Style(color=p.text)
        t.append(line + "\n", style=style)
    return t


def _head_files(git: Git, patches: list[Patch]) -> dict[str, str | None]:
    out: dict[str, str | None] = {}
    for path in {c.path for pt in patches for c in pt.changes if c.action != "untrack"}:
        blob = git.show_file("HEAD", path)
        out[path] = decode_blob(blob)  # bytes outside UTF-8 without loss, like treatment (#259)
    return out


def commits_word(n: int) -> str:
    return "commit" if n == 1 else "commits"


def patch_files(patch: Patch) -> list[str]:
    """Files affected by a fix; for stop-tracking "(only from git)", local edits in .git/."""
    out = [c.path + (" (from git only)" if c.action == "untrack" else "") for c in patch.changes]
    out += [f".git/{'config' if a.kind == 'git_config' else 'hooks/' + a.key}" for a in patch.local]
    return list(dict.fromkeys(out))


def files_text(files: list[str]) -> str:
    shown = " · ".join(files[:FILES_SHOWN])
    more = len(files) - FILES_SHOWN
    return shown + (f" · +{more} more" if more > 0 else "")


INDENT = (
    "\u00a0" * 4
)  # non-breaking spaces – OptionList drops ordinary spaces at the start of a line


def wrapped(text: str, width: int, indent: str = INDENT) -> str:
    """Wrapping without cutting (#217), continuation lines indented like the first one."""
    lines = textwrap.wrap(text, max(10, width - len(indent))) or [""]
    return "\n".join(indent + line for line in lines)


class FixScreen(RepoChromeMixin, BaseScreen):
    help_context = "fix"
    crumb_label = "Treatment"
    BINDINGS = [
        *BaseScreen.BINDINGS,
        *[b for b in bindings("fix") if b.id != "confirm_fix"],
        Binding(
            "enter", "confirm_fix", "confirm", key_display="⏎", priority=True, id="confirm_fix"
        ),
    ]

    def __init__(self, path: str, focus_check: str | None = None) -> None:
        super().__init__()
        self.path = path
        self.focus_check = focus_check
        self.patches: list[Patch] = []
        self.blocked: list[Blocked] = []  # fixable findings whose fix cannot be done
        self.branch = ""
        self.dirty = 0
        self.ready = False
        self.current: Patch | None = None
        self.selected: set[str] | None = None
        self.rows: list[str] = []  # checks in the prescription, one item per check (#217)
        self.variant: dict[str, int] = {}  # chosen variant for checks with several variants
        # content of the affected files in HEAD – predicting the number of commits (would_commit)
        self.head_files: dict[str, str | None] = {}

    @property
    def rd(self) -> RepoDoctorApp:
        return self.app  # type: ignore[return-value]

    @property
    def repo(self) -> RepoResult | None:
        return self.rd.repo(self.path)

    def compose(self) -> ComposeResult:
        yield TopBar()
        yield Static(id="fix-header")
        with Horizontal(id="fix-body"):
            with Vertical(id="rx-panel"):
                yield OptionList(id="rx")
                yield Static(id="rx-summary")
            with VerticalScroll(id="diff-panel"):
                yield Static(id="diff")
        yield KeyBar(
            [
                ("confirm_fix", "create branch"),
                ("fix_publish", "carry through to merge"),
                ("toggle_fix", "select"),
                ("select_all", "all / none"),
                ("j/k", "move"),
            ]
        )

    def on_mount(self) -> None:
        self.load_progress()
        self.query_one("#rx-panel").border_title = " PRESCRIPTION "
        self.query_one("#diff-panel").border_title = " PREVIEW OF CHANGES "
        self._header("preparing fixes…")
        self.prepare()

    def on_resize(self, event: Resize) -> None:
        self._render_diff()

    def on_theme_changed(self) -> None:
        self._render_list()
        self._render_diff()

    def _header(self, message: str | Text) -> None:
        repo = self.repo
        header = self.query_one("#fix-header", Static)
        n = len(self.patches)
        right = count(n, "fixable finding", "fixable findings")
        split_title(
            header,
            "treatment · {v}".format(v=repo.name if repo else "?"),
            right if self.ready else "",
        )
        header.update(message)

    def _repo_context(self, repo: RepoResult) -> RepoContext:
        path = Path(repo.path)
        config = self.rd.config
        with contextlib.suppress(ConfigError):
            config = effective_for_repo(config, load_repo_overrides(path))
        return RepoContext(
            path=path,
            name=repo.name,
            root=repo.root,
            config=config,
            git=Git(path),
            now=self.rd.now(),
        )

    @work(thread=True, exclusive=True, group="fix-prepare")
    def prepare(self) -> None:
        repo = self.repo
        if repo is None:
            deliver(self, self._header, "The repo is no longer in the scan results.")
            return
        try:
            ctx = self._repo_context(repo)
            planned = plan_all(ctx, [f for f in repo.findings if f.fixable])
            dirty = ctx.git.status().dirty
            branch = branch_name(ctx.git, self.rd.now().date())
            self.head_files = _head_files(ctx.git, planned.patches)
        except (GitError, OSError) as err:
            deliver(
                self,
                self._header,
                Text(
                    f"Cannot prepare the fixes: {err}",
                    style=Style(color=self.rd.palette.high),
                ),
            )
            return
        deliver(self, self._prepared, planned.patches, dirty, branch, planned.blocked)

    def _prepared(
        self, patches: list[Patch], dirty: int, branch: str, blocked: list[Blocked] | None = None
    ) -> None:
        self.patches, self.dirty, self.branch, self.ready = patches, dirty, branch, True
        self.blocked = blocked or []
        self._unmark_blocked()
        p = self.rd.palette
        if not patches and self.blocked:
            self._header(
                Text(
                    "The fix cannot be made now – the reason is next to the finding in the list. Esc back.",
                    style=Style(color=p.med),
                )
            )
        elif not patches:
            self._header(
                Text(
                    "No automatically fixable findings. Esc to go back.", style=Style(color=p.muted)
                )
            )
        elif dirty:
            local = (
                " Local-only changes (.git/) can be applied anyway."
                if any(pt.local_only for pt in patches)
                else ""
            )
            self._header(
                Text(
                    f"The repo has uncommitted changes (~{dirty}) – file fixes will not run, repo-doctor does not touch them. Commit them or stash them.{local}",
                    style=Style(color=p.med),
                )
            )
        else:
            self._header(
                Text(
                    "Choose what to fix. Changes are made in a new branch, nothing is pushed.",
                    style=Style(color=p.text),
                )
            )
        self._render_list()
        self.query_one("#rx", OptionList).focus()

    def _unmark_blocked(self) -> None:
        """Findings with an impossible fix are no longer "fixable" (overview, repo card)."""
        repo = self.repo
        ids = {b.check_id for b in self.blocked}
        if repo is None or not ids:
            return
        repo.findings[:] = [
            f.model_copy(update={"fixable": False}) if f.fixable and f.check_id in ids else f
            for f in repo.findings
        ]

    def variants(self, check_id: str) -> list[Patch]:
        return [pt for pt in self.patches if pt.check_id == check_id]

    def patch_for(self, check_id: str) -> Patch:
        options = self.variants(check_id)
        return options[min(self.variant.get(check_id, 0), len(options) - 1)]

    def _severity(self, check_id: str) -> Severity | None:
        repo = self.repo
        found = [f.severity for f in (repo.findings if repo else []) if f.check_id == check_id]
        return max(found, key=lambda s: s.rank) if found else None

    def _merged_with(self, patch: Patch) -> list[str]:
        """Selected fixes that change the same file – they are combined into it (#217)."""
        mine = {c.path for c in patch.changes if c.action != "untrack"}
        return [
            pt.check_id
            for pt in self._chosen()
            if pt.check_id != patch.check_id
            and mine & {c.path for c in pt.changes if c.action != "untrack"}
        ]

    def _row(self, check_id: str, width: int, p: Palette) -> Text:
        """Prescription item: checkbox and check, what the fix does and a note (#217)."""
        patch = self.patch_for(check_id)
        on_ = patch.key in (self.selected or set())
        t = Text("[x] " if on_ else "[ ] ", style=Style(color=p.ok if on_ else p.muted, bold=on_))
        sev = self._severity(check_id)
        if sev is not None:
            t.append(f"{sev.symbol} ", style=Style(color=p.severity(sev)))
        t.append(check_id, style=Style(color=p.text, bold=True))
        t.append("\n" + wrapped(patch.summary or patch.title, width), style=Style(color=p.text))
        notes: list[str] = []
        files = patch_files(patch)
        if patch.changes:
            notes.append("1 commit" + (" · " + files_text(files) if files else ""))
        elif files:
            notes.append(f"local only, nothing is committed · {files_text(files)}")
        merged = self._merged_with(patch) if on_ else []
        if merged:
            notes.append(
                "merged with the fix {other} into one file".format(other=", ".join(merged))
            )
        options = self.variants(check_id)
        if len(options) > 1:
            idx = options.index(patch)
            nxt = options[(idx + 1) % len(options)]
            notes.append(
                "variant {i} of {n} · {key} switches to “{other}”".format(
                    i=idx + 1, n=len(options), key=self.rd.key("fix_variant"), other=nxt.title
                )
            )
        if notes:
            t.append("\n" + wrapped(" · ".join(notes), width), style=Style(color=p.muted))
        doc = load_doc(check_id)
        repo = self.repo
        mine = [f for f in (repo.findings if repo else []) if f.check_id == check_id]
        if doc and (steps := left_steps(doc, mine)):
            left = "by hand: {step}".format(step=steps[0].replace("`", ""))
            t.append("\n" + wrapped(left, width), style=Style(color=p.med))
        t.append("\n")  # space between items
        return t

    def _render_list(self) -> None:
        """Prescription: one item per check, below it the section "Cannot be fixed automatically"."""
        p = self.rd.palette
        lst = self.query_one("#rx", OptionList)
        self.rows = list(dict.fromkeys(pt.check_id for pt in self.patches))
        if self.selected is None:
            # on a repo with uncommitted changes nothing is preselected – the fix would not run anyway
            self.selected = (
                set()
                if self.dirty
                else {
                    self.patch_for(cid).key for cid in self.rows if self.focus_check in (None, cid)
                }
            )
        highlighted = lst.highlighted
        lst.clear_options()
        width = max(24, lst.size.width - 2) if lst.size.width else 60
        for cid in self.rows:
            lst.add_option(Option(self._row(cid, width, p), id=cid))
        if self.blocked:
            # after the fixes, so the index in the list still matches self.rows
            head = Text(
                f"CANNOT BE FIXED AUTOMATICALLY · {len(self.blocked)}",
                style=Style(color=p.accent, bold=True),
            )
            lst.add_option(Option(head, id="blocked-head", disabled=True))
        for item in self.blocked:
            line = Text(" –  ", style=Style(color=p.muted))
            sev = self._severity(item.check_id)
            if sev is not None:
                line.append(f"{sev.symbol} ", style=Style(color=p.severity(sev)))
            line.append(item.check_id, style=Style(color=p.text, bold=True))
            for reason in item.reasons:
                line.append("\n" + wrapped(reason, width), style=Style(color=p.med))
            lst.add_option(Option(line, id=f"blocked:{item.check_id}", disabled=True))
        if highlighted is not None and highlighted < len(self.rows):
            lst.highlighted = highlighted
        elif self.focus_check and self.focus_check in self.rows:
            lst.highlighted = self.rows.index(self.focus_check)
        elif self.rows:
            lst.highlighted = 0
        self._summary()
        self._render_diff()
        self._keys()

    def _keys(self) -> None:
        n = self.commit_count(self._chosen())
        keys: list[str | tuple[str, str]] = []
        if self.patches and (not self.dirty or any(pt.local_only for pt in self.patches)):
            label = f"create branch ({n} {commits_word(n)})" if n else "apply selected"
            keys.append(("confirm_fix", label))
        if self.patches and not self.dirty:
            keys.append(("fix_publish", "carry through to merge"))
        keys += [("toggle_fix", "select"), ("select_all", "all / none")]
        if any(len(self.variants(cid)) > 1 for cid in self.rows):
            keys.append(("fix_variant", "another variant"))
        keys.append(("j/k", "move"))
        self.query_one(KeyBar).set_items(keys)

    def status_default(self) -> StatusMessage | None:
        from repo_doctor.tui.app import StatusMessage

        if not self.ready or not self.patches:
            return None
        repo = self.repo
        default = (repo.state.default_branch or repo.state.branch or "main") if repo else "main"
        return StatusMessage(
            f"Nothing changes until you confirm. The working tree and branch {default} stay untouched, nothing is pushed.",
            "information",
        )

    def commit_count(self, chosen: list[Patch]) -> int:
        """How many commits treatment really creates – a fix that changes nothing is not counted."""
        return sum(would_commit(chosen, lambda path: self.head_files.get(path)))

    def _chosen(self) -> list[Patch]:
        return [pt for pt in self.patches if pt.key in (self.selected or set())]

    def _summary(self) -> None:
        """The "What happens" block: branch, commits, files and two ways forward (#217)."""
        p = self.rd.palette
        muted, text = Style(color=p.muted), Style(color=p.text)
        chosen = self._chosen()
        c = self.commit_count(chosen)
        t = Text("WHAT HAPPENS\n", style=Style(color=p.accent, bold=True))
        if not chosen:
            t.append(
                "nothing selected – {key} selects a fix".format(key=self.rd.key("toggle_fix")),
                style=muted,
            )
            self.query_one("#rx-summary", Static).update(t)
            return
        label_w = max(len("branch"), len("files"), len("then")) + 1
        t.append(f"{'branch':<{label_w}}", style=muted)
        if c:
            t.append(self.branch, style=Style(color=p.accent, bold=True))
            t.append(f"  ·  {c} {commits_word(c)}\n", style=text)
        else:
            t.append("none – the selected fixes change only .git/\n", style=text)
        files = list(dict.fromkeys(f for pt in chosen for f in patch_files(pt)))
        t.append(f"{'files':<{label_w}}", style=muted)
        t.append(files_text(files) + "\n", style=text)
        t.append(f"{'then':<{label_w}}", style=muted)
        key = Style(color=p.accent, bold=True)
        t.append(self.rd.key("confirm_fix").replace("enter", "⏎"), style=key)
        t.append(" branch only, you send it yourself on the next page\n", style=text)
        if c and not self.dirty:
            t.append(" " * label_w)
            t.append(self.rd.key("fix_publish"), style=key)
            t.append(" branch → push → PR → merge only after green CI", style=text)
        self.query_one("#rx-summary", Static).update(t)

    def _render_diff(self) -> None:
        if not self.is_mounted:
            return
        panel = self.query_one("#diff-panel")
        patch = self.current or (self.patches[0] if self.patches else None)
        if patch is None:
            # without a fix at least an explanation why it cannot be done (#201)
            text = Text()
            for item in self.blocked:
                text.append(
                    f"{item.check_id}\n", style=Style(color=self.rd.palette.text, bold=True)
                )
                for reason in item.reasons:
                    text.append(f"! {reason}\n", style=Style(color=self.rd.palette.med))
                text.append("\n")
            self.query_one("#diff", Static).update(text)
            return
        n_files = len(patch_files(patch))
        panel.border_title = " PREVIEW · {check} · {files} ".format(
            check=patch.check_id,
            files=count(n_files, "file", "files"),
        )
        width = max(20, panel.size.width - 4)
        text = diff_text(patch.diff(), self.rd.palette, width)
        if patch.notes:
            # notice right below the diff, not only in the final message (#217)
            text.append("\n")
            for note in patch.notes:
                text.append(
                    wrapped(f"! {note}", width, indent="") + "\n",
                    style=Style(color=self.rd.palette.med),
                )
        self.query_one("#diff", Static).update(text)

    @on(OptionList.OptionHighlighted, "#rx")
    def _highlighted(self, event: OptionList.OptionHighlighted) -> None:
        cid = event.option.id
        self.current = self.patch_for(cid) if cid in self.rows else None
        self._render_diff()

    @on(OptionList.OptionSelected, "#rx")
    def _selected_option(self, event: OptionList.OptionSelected) -> None:
        self.action_toggle_fix()

    def action_toggle_fix(self) -> None:
        lst = self.query_one("#rx", OptionList)
        if lst.highlighted is None or self.selected is None or not self.patches:
            return
        if lst.highlighted >= len(self.rows):
            return
        patch = self.patch_for(self.rows[lst.highlighted])
        if patch.key in self.selected:
            self.selected.discard(patch.key)
        else:
            # variants of one check are mutually exclusive
            self.selected -= {o.key for o in self.variants(patch.check_id)}
            self.selected.add(patch.key)
        self._render_list()

    def action_fix_variant(self) -> None:
        """Switches the item to the next fix variant; a selected one stays selected (#217)."""
        lst = self.query_one("#rx", OptionList)
        if lst.highlighted is None or lst.highlighted >= len(self.rows) or self.selected is None:
            return
        cid = self.rows[lst.highlighted]
        options = self.variants(cid)
        if len(options) < 2:
            self.notify("This fix has only one variant.")
            return
        old = self.patch_for(cid)
        self.variant[cid] = (options.index(old) + 1) % len(options)
        new = self.patch_for(cid)
        if old.key in self.selected:
            self.selected.discard(old.key)
            self.selected.add(new.key)
        self.current = new
        self._render_list()

    def action_select_all(self) -> None:
        if self.selected is None:
            return
        ids = {self.patch_for(cid).key for cid in self.rows}
        self.selected = set() if self.selected >= ids else ids
        self._render_list()

    def action_confirm_fix(self) -> None:
        if not self.ready:
            return
        chosen = [pt for pt in self.patches if pt.key in (self.selected or set())]
        if self.dirty and any(pt.changes for pt in chosen):
            self.notify(
                "The repo has uncommitted changes – file fixes will not run.", severity="error"
            )
            return
        if not chosen:
            self.notify(
                "Nothing is selected ({key} selects, {key2} all).".format(
                    key=self.rd.key("toggle_fix"), key2=self.rd.key("select_all")
                ),
                severity="warning",
            )
            return
        repo = self.repo
        default = (repo.state.default_branch or repo.state.branch or "main") if repo else "main"
        n = self.commit_count(chosen)
        body = Text()
        if n:
            body.append("\nA new branch will be created\n  ")
            body.append(self.branch, style=Style(color=self.rd.palette.accent, bold=True))
            body.append(
                f"\nCommits: {n}. Nothing is pushed, {default} stays\nunchanged and uncommitted files are left alone.\n"
            )
        local = [a.description for pt in chosen for a in pt.local]
        if local:
            body.append("\nLocal only in .git/ (nothing is committed):\n")
            for desc in local:
                body.append(f"  • {desc}\n")

        def decided(ok: bool | None) -> None:
            if ok:
                self.do_apply(chosen)
            else:
                self.notify("Treatment cancelled – nothing changed.")

        self.app.push_screen(
            ConfirmDialog("Confirm treatment", body, confirm_label="Apply"), decided
        )

    def action_fix_publish(self) -> None:
        """Treat the selected ones and carry them through push → PR → CI → merge in the background (#70)."""
        if not self.ready:
            return
        chosen = [pt for pt in self.patches if pt.key in (self.selected or set())]
        if not chosen:
            self.notify(
                "Nothing is selected ({key} selects, {key2} all).".format(
                    key=self.rd.key("toggle_fix"), key2=self.rd.key("select_all")
                ),
                severity="warning",
            )
            return
        if self.dirty:
            self.notify(
                "The repo has uncommitted changes – fixes will not run, the workflow cannot start.",
                severity="error",
            )
            return
        if self.rd.offline:
            self.notify(
                "The workflow needs the host – turn off offline mode ({key}).".format(
                    key=self.rd.key("toggle_offline")
                ),
                severity="warning",
            )
            return
        if not any(pt.changes for pt in chosen):
            self.notify(
                "The selected fixes only change .git/ – nothing to publish, use {key}.".format(
                    key=self.rd.key("confirm_fix")
                ),
                severity="warning",
            )
            return
        repo = self.repo
        default = (repo.state.default_branch or repo.state.branch or "main") if repo else "main"
        n = self.commit_count(chosen)
        body = Text()
        body.append("\nIn the background, in order:\n")
        body.append(f"  1. new branch {self.branch} ({n} {commits_word(n)})\n")
        body.append("  2. push of this branch only (never force)\n")
        body.append(f"  3. pull request into {default}\n")
        body.append("  4. waiting for CI\n")
        body.append(
            "  5. after GREEN CI, merge on the host (repo-doctor does not undo it; only a revert commit can)\n"
        )
        body.append(
            "\nOn a CI failure, a conflict or a refusal by the host the workflow stops and notifies you in Running and waiting on the Dashboard. The branch and the PR stay for finishing by hand.\n"
        )

        def decided(ok: bool | None) -> None:
            if not ok:
                self.notify("Cancelled – nothing was changed.")
                return
            if self.rd.workflows.start_heal(self.path, chosen):
                self.notify(
                    "The workflow is running in the background. Progress is in Running and waiting on the Dashboard.",
                    title="Heal and publish",
                )
                self.app.pop_screen()

        self.app.push_screen(
            ConfirmDialog("Heal and carry through to merge", body, confirm_label="Start workflow"),
            decided,
        )

    @work(thread=True, exclusive=True, group="fix-apply")
    def do_apply(self, chosen: list[Patch]) -> None:
        repo = self.repo
        if repo is None:
            return
        try:
            result = apply(
                Git(Path(repo.path)),
                chosen,
                today=self.rd.now().date() if self.rd.now() else date.today(),
            )
        except (FixRefused, GitError) as err:
            message = str(err) if isinstance(err, FixRefused) else f"git selhal: {err.stderr}"
            notify_from_thread(
                self, message, title="Treatment failed", severity="error", timeout=10
            )
            return
        deliver(self, self._applied, result, closed=self._report_applied)

    def _applied(self, result: ApplyResult) -> None:
        self._report_applied(result)
        if result.branch:
            # straight to Publishing fixes – from the overview `p` would mean the filter, not publishing (#199)
            from repo_doctor.tui.screens.publish import PublishScreen

            self.app.switch_screen(PublishScreen(self.path))
        else:
            self.app.pop_screen()

    def _report_applied(self, result: ApplyResult) -> None:
        """Treatment result – announced even after the screen is closed (then it no longer switches anywhere)."""
        n = len(result.commits)
        parts = []
        if result.branch:
            parts.append(
                f"Created branch {result.branch} ({n} {commits_word(n)}). Nothing was pushed – review and send it here on the Publishing fixes page, Esc to go back."
            )
        parts.extend(f"✓ {desc}" for desc in result.local)
        if note := unchanged_note(result):
            parts.append(f"· {note}")
        msg = "\n".join(parts)
        for note in result.notes:
            msg += f"\n! {note}"
        self.notify(msg, title="Treatment done", timeout=15)
