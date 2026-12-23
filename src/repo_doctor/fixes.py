"""Fixes: planning (without any change) and applying them to a new branch.

Applying never touches the working tree, the index or the current branch: commits are built
in a temporary index (`GIT_INDEX_FILE`) via `hash-object`/`write-tree`/`commit-tree`
and finally a new branch `repo-doctor/fixes-<date>` is created. Nothing is pushed.
"""

from __future__ import annotations

import difflib
import os
from collections import defaultdict
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import date

from repo_doctor.checks.base import Check, RepoContext, get_check
from repo_doctor.gitwrap import Git, GitError
from repo_doctor.guard import HOOK_MARKER
from repo_doctor.models import (
    FileChange,
    Finding,
    LocalAction,
    Patch,
    decode_blob,
    encode_text,
    lossy,
)
from repo_doctor.words import files as files_word

BRANCH_PREFIX = "repo-doctor/fixes-"
MAX_UNTRACK_LINES = 20  # preview: more files that stop being tracked are only counted


class FixRefused(Exception):
    """The fix cannot be done safely; the message explains why."""


@dataclass
class ApplyResult:
    branch: str | None  # None if nothing was committed (local actions only)
    commits: list[tuple[str, str]] = field(default_factory=list)  # (check_id, sha)
    notes: list[str] = field(default_factory=list)
    local: list[str] = field(default_factory=list)  # descriptions of the local actions performed
    # selected fixes that changed nothing (the file is already fine) – (check_id, title)
    unchanged: list[tuple[str, str]] = field(default_factory=list)


def unchanged_note(result: ApplyResult) -> str | None:
    """Sentence about selected fixes that changed nothing (#192) – otherwise they would get lost silently."""
    if not result.unchanged:
        return None
    names = ", ".join(f"{title} ({check_id})" for check_id, title in result.unchanged)
    return f"Unchanged, the file is already fine: {names}"


def render_diff(patch: Patch) -> str:
    out: list[str] = []
    for action in patch.local:
        if action.kind == "git_config":
            out.append("--- .git/config (local only, nothing is committed)\n+++ .git/config\n")
            out.append(f"@@ [{action.key.split('.', 1)[0]}] @@\n")
            if action.display_old is not None:
                out.append(f"-{action.key} = {action.display_old}\n")
            out.append(f"+{action.key} = {action.display_new or action.value}\n")
        else:
            out.append(f"--- /dev/null\n+++ .git/hooks/{action.key} (local only, executable)\n")
            lines = action.value.splitlines()
            out.append(f"@@ -0,0 +1,{len(lines)} @@\n")
            out.extend(f"+{line}\n" for line in lines)
    untracked = 0
    for change in patch.changes:
        new = change.result(change.old)
        if new is None:
            untracked += 1
            if untracked > MAX_UNTRACK_LINES:
                continue
            out.append(
                f"--- a/{change.path}\n+++ /dev/null\n@@ removed from git (the file stays on disk) @@\n"
            )
            continue
        # bytes outside UTF-8 (surrogateescape) show up as U+FFFD in the preview
        old_lines = lossy(change.old or "").splitlines(keepends=True)
        new_lines = lossy(new).splitlines(keepends=True)
        from_name = f"a/{change.path}" if change.old is not None else "/dev/null"
        out.extend(difflib.unified_diff(old_lines, new_lines, from_name, f"b/{change.path}"))
        if out and not out[-1].endswith("\n"):
            out[-1] += "\n"
    if untracked > MAX_UNTRACK_LINES:
        out.append(
            f"… and {untracked - MAX_UNTRACK_LINES} more files will no longer be tracked (they stay on disk)\n"
        )
    return "".join(out)


@dataclass
class Blocked:
    """The check has findings marked as fixable, but the fix cannot be made (#201)."""

    check_id: str
    reasons: list[str]
    findings: list[Finding]


@dataclass
class Plan:
    patches: list[Patch]
    blocked: list[Blocked] = field(default_factory=list)


GITIGNORE_FIRST = frozenset({"gitignore-missing", "gitignore-incomplete"})


def plan_all(repo: RepoContext, findings: list[Finding]) -> Plan:
    """Patches for fixable findings, and checks for which no fix was produced (with the reason).

    Writes nothing. A patch without changes only carries the reason (`notes`) why the fix is not possible.
    """
    grouped: dict[str, list[Finding]] = defaultdict(list)
    for f in findings:
        if f.fixable:
            grouped[f.check_id].append(f)
    result = Plan(patches=[])
    # the basic .gitignore first: general patterns (`.env`) then cover specific paths
    # from other fixes (`/.env`) and those are not added to the file (#213)
    order = sorted(grouped, key=lambda cid: cid not in GITIGNORE_FIRST)
    for check_id in order:
        items = grouped[check_id]
        check: Check | None = get_check(check_id)
        if check is None:
            continue
        reasons: list[str] = []
        usable = False
        for patch in check.fixes(repo, items):
            if patch.changes or patch.local:
                result.patches.append(patch)
                usable = True
            else:
                reasons.extend(patch.notes)
        if not usable:
            result.blocked.append(
                Blocked(check_id, reasons or ["the fix could not be prepared"], items)
            )
    return result


def plan(repo: RepoContext, findings: list[Finding]) -> list[Patch]:
    """Generates patches for fixable findings. Writes nothing."""
    return plan_all(repo, findings).patches


def branch_name(git: Git, today: date) -> str:
    base = f"{BRANCH_PREFIX}{today:%Y-%m-%d}"
    name, n = base, 1
    while git.ref_exists(f"refs/heads/{name}"):
        n += 1
        name = f"{base}-{n}"
    return name


def preflight(git: Git) -> str:
    """Verifies that the fix can be made. Returns the HEAD SHA."""
    status = git.status()
    if status.dirty:
        raise FixRefused(
            f"The repo has uncommitted changes ({files_word(status.dirty)}). repo-doctor does not touch them – commit or stash them and try again."
        )
    head = git.head_sha()
    if head is None:
        raise FixRefused("The repo has no commit yet, there is nothing to create a branch from.")
    return head


# Local changes the treatment may make (it changes nothing else in `.git/config`).
LOCAL_CONFIG_KEYS = frozenset({"user.email"})
LOCAL_HOOKS = frozenset({"pre-push"})


def apply(git: Git, patches: list[Patch], *, today: date | None = None) -> ApplyResult:
    """Files: a branch with one commit per check (neither the working tree nor HEAD changes).
    Local actions (`user.email`, pre-push hook) are written only to the repo's `.git/`."""
    if not patches:
        raise FixRefused("No fix was selected.")
    if git.dubious_ownership():
        raise FixRefused("The repo belongs to another user – repo-doctor never changes it.")
    if len({p.check_id for p in patches}) != len(patches):
        raise FixRefused("Only one fix variant can be selected per check.")
    result = ApplyResult(branch=None)
    file_patches = [p for p in patches if p.changes]
    if file_patches:
        _apply_files(git, file_patches, result, today or date.today())
    for patch in patches:
        for action in patch.local:
            _apply_local(git, action)
            result.local.append(action.description)
        if patch.local and not patch.changes:
            result.notes.extend(patch.notes)
    if not result.commits and not result.local:
        raise FixRefused("The selected fixes change nothing (they are probably applied already).")
    return result


def _apply_local(git: Git, action: LocalAction) -> None:
    if action.kind == "git_config":
        if action.key not in LOCAL_CONFIG_KEYS:
            raise FixRefused(f"The fix cannot set the local setting {action.key}.")
        git.run("config", "--local", "--end-of-options", action.key, action.value)
        return
    if action.key not in LOCAL_HOOKS:
        raise FixRefused(f"The fix does not install the {action.key} hook.")
    hooks = git.hooks_dir()
    target = hooks / action.key
    # a foreign .git can slip in hooks/ or a hook as a symlink (e.g. into ~/.local/bin)
    if hooks.is_symlink() or target.is_symlink():
        raise FixRefused(f"{target} is a symlink – repo-doctor does not write to it.")
    if hasattr(os, "getuid") and hooks.parent.stat().st_uid != os.getuid():
        raise FixRefused(f"{hooks.parent} belongs to another user – the hook is not installed.")
    if target.exists() and HOOK_MARKER not in target.read_text("utf-8", "replace"):
        raise FixRefused(
            f"{target} already exists (a custom hook) – repo-doctor will not overwrite it. Add this to it by hand: repo-doctor guard"
        )
    hooks.mkdir(exist_ok=True)
    fd = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o755)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        fh.write(action.value)
    target.chmod(0o755)


# symlink, directory and submodule: the "file" content is the link target or a commit reference – the treatment
# never overwrites them with a regular file (#259)
FROZEN_MODES = frozenset({"120000", "040000", "160000"})


@dataclass
class HeadFiles:
    """Content and mode of the affected files in HEAD (for composing fixes without writing)."""

    content: dict[str, str | None] = field(default_factory=dict)
    modes: dict[str, str] = field(default_factory=dict)

    def read(self, path: str) -> str | None:
        return self.content.get(path)

    def frozen(self, path: str) -> bool:
        return self.modes.get(path) in FROZEN_MODES


def head_files(git: Git, patches: list[Patch], ref: str = "HEAD") -> HeadFiles:
    """Modes of all affected paths and the content of those that are not a symlink or directory."""
    paths = sorted({c.path for p in patches for c in p.changes})
    out = HeadFiles(modes=git.tree_modes(ref, paths))
    for path in {c.path for p in patches for c in p.changes if c.action != "untrack"}:
        out.content[path] = None if out.frozen(path) else decode_blob(git.show_file(ref, path))
    return out


class Composer:
    """Composing fixes on top of the HEAD content – the same for the treatment, preview and commit count (#199).

    `step(patch)` returns the patch's real changes as `(path, new content)`, `None` = stop
    tracking. Paths that are a symlink, directory or submodule in HEAD are skipped (`skipped`)."""

    def __init__(
        self, read: Callable[[str], str | None], frozen: Callable[[str], bool] | None = None
    ) -> None:
        self.read = read
        self.frozen = frozen or (lambda _path: False)
        self.head: dict[str, str | None] = {}
        self.overlay: dict[str, str | None] = {}
        self.order: list[str] = []  # paths in the order of their first change (preview)
        self.created: set[str] = set()  # not in HEAD, created by an earlier fix
        self.skipped: list[str] = []

    def original(self, path: str) -> str | None:
        if path not in self.head:
            self.head[path] = self.read(path)
        return self.head[path]

    def step(self, patch: Patch) -> list[tuple[str, str | None]]:
        ops: list[tuple[str, str | None]] = []
        for change in patch.changes:
            path = change.path
            if self.frozen(path):
                if path not in self.skipped:
                    self.skipped.append(path)
                continue
            if change.action == "untrack":  # tracked file – no need to read the content
                if self.overlay.get(path, "") is not None:
                    ops.append((path, None))
                    self._touch(path)
                self.overlay[path] = None
                continue
            current = self.overlay[path] if path in self.overlay else self.original(path)
            new = change.result(current, created_in_batch=path in self.created)
            if new != current:
                ops.append((path, new))
                self._touch(path)
                if current is None and path not in self.overlay:
                    self.created.add(path)
            self.overlay[path] = new
        return ops

    def _touch(self, path: str) -> None:
        if path not in self.order:
            self.order.append(path)


def would_commit(
    patches: list[Patch],
    read: Callable[[str], str | None],
    frozen: Callable[[str], bool] | None = None,
) -> list[bool]:
    """For each patch, whether the treatment creates a commit (same composition as `_apply_files`).

    `read(path)` returns the file content in HEAD (None = does not exist). No writing, no index –
    so the commit count in the preview and confirmation matches the result (#199)."""
    composer = Composer(read, frozen)
    return [bool(composer.step(patch)) for patch in patches]


def skipped_note(paths: list[str]) -> str | None:
    if not paths:
        return None
    return "Unchanged, a symlink or folder is never rewritten: {paths}".format(
        paths=", ".join(paths)
    )


def render_composed(patches: list[Patch], files: HeadFiles) -> str:
    """Preview of the result of all selected fixes (#259): one diff per file against HEAD, fixes
    of the same file composed in sequence just like in the treatment. Local actions first."""
    composer = Composer(files.read, files.frozen)
    for patch in patches:
        composer.step(patch)
    changes: list[FileChange] = []
    for path in composer.order:
        new = composer.overlay[path]
        if new is None:
            changes.append(FileChange(path=path, action="untrack"))
        else:
            old = composer.head.get(path)
            changes.append(FileChange(path=path, action="replace", content=new, old=old))
    merged = Patch(
        check_id="",
        title="",
        summary="",
        changes=changes,
        local=[a for p in patches for a in p.local],
    )
    out = render_diff(merged)
    if note := skipped_note(composer.skipped):
        out += f"! {note}\n"
    return out


def preview(git: Git, patches: list[Patch]) -> str:
    """Combined preview of the selected fixes against HEAD (CLI, MCP)."""
    return render_composed(patches, head_files(git, patches))


def _apply_files(git: Git, patches: list[Patch], result: ApplyResult, today: date) -> None:
    head = preflight(git)
    name = branch_name(git, today)
    result.branch = name
    paths = sorted({c.path for p in patches for c in p.changes})
    modes = git.tree_modes(head, paths)
    composer = Composer(
        lambda path: decode_blob(git.show_file(head, path)),
        lambda path: modes.get(path) in FROZEN_MODES,
    )
    parent = head
    with git.temp_index() as idx:
        idx.read_tree(head)
        tree = idx.write_tree()
        for patch in patches:
            untrack: list[str] = []  # bulk removal from tracking (#196: node_modules…)
            for path, new in composer.step(patch):
                if new is None:
                    untrack.append(path)
                    continue
                idx.remove_many(untrack)
                untrack = []
                # file mode from HEAD (the executable bit stays), new file 100644 (#259)
                idx.add_blob(path, git.hash_object(encode_text(new)), modes.get(path, "100644"))
            idx.remove_many(untrack)
            new_tree = idx.write_tree()
            if new_tree == tree:
                if not patch.local:
                    result.unchanged.append((patch.check_id, patch.title))
                continue
            tree = new_tree
            parent = idx.commit_tree(tree, parent, patch.commit_message)
            result.commits.append((patch.check_id, parent))
            result.notes.extend(patch.notes)
    if note := skipped_note(composer.skipped):
        result.notes.append(note)
    if not result.commits:
        result.branch = None
        return
    try:
        git.create_branch(name, parent)
    except GitError as err:  # pragma: no cover - race with another process
        raise FixRefused(f"Cannot create branch {name}: {err.stderr}") from err
