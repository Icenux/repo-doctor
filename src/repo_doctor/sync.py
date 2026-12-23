"""Sync with the remote – the only feature that changes the working tree, and only by fast-forward.

"Fast-forward" = `git merge --ff-only @{u}` for a repo that is clean, is on its tracked branch
and has not diverged. Never a merge commit, rebase, reset or push. Hooks stay disabled
(`core.hooksPath=/dev/null`). The state is checked again right before running.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Literal

from repo_doctor.gitwrap import Git, GitError
from repo_doctor.models import RepoState

State = Literal[
    "clean", "behind", "ahead", "diverged", "no-upstream", "detached", "untrusted", "error"
]  # fmt: skip
STATE_LABELS: dict[str, str] = {
    "clean": "up to date",
    "behind": "behind",
    "ahead": "ahead",
    "diverged": "diverged",
    "no-upstream": "no tracked branch",
    "detached": "detached HEAD",
    "untrusted": "foreign owner",
    "error": "error",
}


@dataclass
class SyncStatus:
    path: Path
    name: str
    state: State
    branch: str | None = None
    upstream: str | None = None
    ahead: int = 0  # current branch vs. `upstream` (`Git.tracking`, like RepoState)
    behind: int = 0
    unpushed: int = 0  # unpushed commits in all branches (`Git.unpushed_total`)
    dirty: int = 0  # changes in tracked files (staged, modified, conflicted)
    files: list[str] = field(default_factory=list)  # files the fast-forward changes
    kept: list[str] = field(default_factory=list)  # stop being tracked, stay on disk
    reason: str | None = None  # why it cannot fast-forward (None = it can)
    fetch_error: str | None = None

    @property
    def can_fast_forward(self) -> bool:
        return self.state == "behind" and self.reason is None


def overwrite_clash(git: Git, files: list[str]) -> list[str]:
    """Files from `files` that sit on untracked or ignored paths of the working tree."""
    changed = set(git.status().paths)  # status also returns untracked entries (files and "dir/")
    # the fast-forward would overwrite ignored files (e.g. a local .env) without warning
    ignored = git.run(
        "ls-files", "-z", "--others", "--ignored", "--exclude-standard", "--directory", check=False
    )
    changed.update(p for p in ignored.split("\0") if p)
    return sorted(
        f for f in files for u in changed if f == u or (u.endswith("/") and f.startswith(u))
    )


def kept_files(git: Git, old: str, new: str, *, after: bool = False) -> list[str]:
    """Files that commits `old..new` stop tracking and also ignore.

    This is exactly what the `env-committed` fix does (`git rm --cached` + a line in `.gitignore`):
    the file should stay on disk. A fast-forward would delete it, so `restore_files` puts it back
    (#198). `after=False` predicts from `.gitignore` in `new` (preview), `after=True` applies
    after the fast-forward, based on the working tree."""
    out = git.run(
        "diff", "--name-only", "-z", "--no-renames", "--diff-filter=D", old, new, "--", check=False
    )
    deleted = [p for p in out.split("\0") if p]
    if not deleted:
        return []
    if after:
        ignored = git.check_ignore(deleted)
    else:
        import tempfile

        rules = git.show_file(new, ".gitignore") or b""
        with tempfile.NamedTemporaryFile(prefix="rd-ignore-") as fh:
            fh.write(rules)
            fh.flush()
            ignored = git.check_ignore(deleted, extra_excludes=Path(fh.name))
    return [p for p in deleted if p in ignored]


def _safe_parent(root: Path, target: Path) -> bool:
    """Create missing folders for `target` one level at a time; none may be a symlink or lead
    outside `root` (otherwise nothing is created and False is returned)."""
    rel = target.relative_to(root)
    if ".." in rel.parts:
        return False
    current = root
    for part in rel.parts[:-1]:
        current = current / part
        if current.is_symlink():
            return False
        if not current.exists():
            current.mkdir()
        elif not current.is_dir():
            return False
    return True


def restore_files(git: Git, old: str, paths: list[str]) -> list[str]:
    """Put back on disk the files from commit `old` that are missing after the fast-forward.
    Nothing is overwritten: an existing file (or symlink) stays. Only regular files are restored,
    with owner-only permissions (they often hold secrets). Returns the restored paths."""
    import os

    top = git.toplevel()
    if top is None:
        return []
    root = top.resolve()
    restored: list[str] = []
    for rel in paths:
        target = root / rel
        if target.exists() or target.is_symlink():
            continue
        entry = git.run("ls-tree", "-z", old, "--", rel, check=False).split("\0")[0]
        mode = entry.split(" ", 1)[0] if entry else ""
        if mode not in ("100644", "100755"):
            continue
        try:
            if not _safe_parent(root, target):
                continue  # the folder is a symlink or leads outside the repo
            blob = git.show_file(old, rel)
            if blob is None:
                continue
            fd = os.open(
                target,
                os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
                0o700 if mode == "100755" else 0o600,
            )
            with os.fdopen(fd, "wb") as fh:
                fh.write(blob)
        except OSError:
            continue
        restored.append(rel)
    return restored


def kept_note(files: list[str]) -> str:
    return "No longer tracked, kept on disk (repo-doctor restores them from the original commit after the merge): {files}".format(
        files=", ".join(files[:10])
    )


def restored_note(files: list[str]) -> str:
    return "Restored on disk (no longer tracked, in .gitignore): {files}".format(
        files=", ".join(files[:10])
    )


def _plan_reason(git: Git, st: SyncStatus) -> str | None:
    if st.state != "behind":
        return {
            "clean": "already up to date",
            "ahead": "it only has unpushed commits – nothing to catch up on",
            "diverged": "diverged history – resolve it by hand (merge/rebase), repo-doctor only fast-forwards",
            "no-upstream": "the branch does not track any remote branch",
            "detached": "not on a branch (detached HEAD)",
            "untrusted": "the repository belongs to another user – nothing is changed",
        }.get(st.state, "the repository state cannot be determined")
    if st.dirty:
        return f"uncommitted changes in tracked files ({st.dirty})"
    if not git.worktree_is_path():
        return "the repository working tree is elsewhere than the repo (core.worktree) – nothing is changed"
    if any(k.startswith(("filter.", "merge.")) for k, _ in git.hardening_pairs()):
        return "the repo has custom filters/drivers in .git/config – catch up by hand (git pull --ff-only)"
    clash = overwrite_clash(git, st.files)
    if clash:
        return "untracked or ignored files would be overwritten: {files}".format(
            files=", ".join(clash[:3])
        )
    return None


def status(path: Path, *, fetch: bool = False) -> SyncStatus:
    """Repo state vs. its tracked branch (optionally after `git fetch`, network rules from 0.1.4/0.2.0)."""
    git = Git(path)
    st = SyncStatus(path=path, name=path.name, state="error")
    try:
        if git.dubious_ownership():
            st.state, st.reason = (
                "untrusted",
                "the repository belongs to another user – nothing is changed",
            )
            return st
        if fetch:
            try:
                git.fetch()
            except GitError as err:
                from repo_doctor.sshhelp import friendly_git_error

                st.fetch_error = friendly_git_error(err.stderr, None)[:300]
        st.branch = git.current_branch()
        st.unpushed = git.unpushed_total()
        if st.branch is None:
            st.state = "detached"
        else:
            # same calculation as the scan (RepoState.ahead/behind) – so the overview and Sync
            # agree for the same state of refs (#285)
            tracking = git.tracking()
            if tracking is None:
                st.state = "no-upstream"
            else:
                st.upstream, st.ahead, st.behind = tracking
                st.state = (
                    "diverged" if st.ahead and st.behind
                    else "behind" if st.behind
                    else "ahead" if st.ahead
                    else "clean"
                )  # fmt: skip
                if st.behind:
                    st.files = [
                        f
                        for f in git.run("diff", "--name-only", "-z", "HEAD", "@{u}", "--").split(
                            "\0"
                        )
                        if f
                    ]
                    st.kept = kept_files(git, "HEAD", "@{u}")
        s = git.status()
        st.dirty = s.staged + s.modified + s.conflicted
        st.reason = _plan_reason(git, st)
    except (GitError, OSError, ValueError) as err:
        st.state, st.reason = "error", str(err)[:300]
    return st


def update_state(state: RepoState, st: SyncStatus) -> None:
    """Overwrite the repo state from the scan with the live state from Sync (after fetch or fast-forward).

    Otherwise the overview showed numbers from scan time and disagreed with Sync (#285)."""
    if st.state in ("error", "untrusted"):
        return
    state.branch = st.branch
    state.detached = st.state == "detached"
    state.unpushed = st.unpushed
    tracked = st.upstream is not None
    state.upstream = st.upstream
    state.ahead = st.ahead if tracked else None
    state.behind = st.behind if tracked else None


@dataclass
class SyncResult:
    updated: list[tuple[Path, int]] = field(default_factory=list)  # (repo, number of commits)
    skipped: list[tuple[Path, str]] = field(default_factory=list)
    restored: list[tuple[Path, list[str]]] = field(default_factory=list)  # restored to disk


def fast_forward(paths: list[Path]) -> SyncResult:
    """Fast-forward. Each repo's state is checked again right before (without fetch)."""
    result = SyncResult()
    for path in paths:
        st = status(path)
        if not st.can_fast_forward:
            result.skipped.append((path, st.reason or "cannot fast-forward"))
            continue
        git = Git(path)
        try:
            old = git.rev_parse("HEAD") or "HEAD"
            git.run("merge", "--ff-only", "--no-edit", "--quiet", "@{u}")
        except GitError as err:
            result.skipped.append((path, err.stderr[:200] or "git merge --ff-only selhal"))
            continue
        result.updated.append((path, st.behind))
        keep = sorted(set(st.kept) | set(kept_files(git, old, "HEAD", after=True)))
        if keep and (back := restore_files(git, old, keep)):
            result.restored.append((path, back))
    return result
