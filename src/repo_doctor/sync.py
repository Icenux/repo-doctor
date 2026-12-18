"""Synchronizace s remotem – jediná funkce, která mění pracovní strom, a jen fast-forwardem.

„Rychle dohnat“ = `git merge --ff-only @{u}` u repa, které je čisté, je na sledované větvi
a není rozdělené. Nikdy merge commit, rebase, reset ani push. Hooky zůstávají vypnuté
(`core.hooksPath=/dev/null`). Před provedením se stav ověří znovu.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Literal

from repo_doctor.gitwrap import Git, GitError
from repo_doctor.i18n import N_, _
from repo_doctor.models import RepoState

State = Literal[
    "clean", "behind", "ahead", "diverged", "no-upstream", "detached", "untrusted", "error"
]  # fmt: skip
STATE_LABELS: dict[str, str] = {
    "clean": N_("aktuální"),
    "behind": N_("pozadu"),
    "ahead": N_("napřed"),
    "diverged": N_("rozdělené"),
    "no-upstream": N_("bez sledované větve"),
    "detached": N_("detached HEAD"),
    "untrusted": N_("cizí vlastník"),
    "error": N_("chyba"),
}


@dataclass
class SyncStatus:
    path: Path
    name: str
    state: State
    branch: str | None = None
    upstream: str | None = None
    ahead: int = 0  # aktuální větev vůči `upstream` (`Git.tracking`, jako RepoState)
    behind: int = 0
    unpushed: int = 0  # nepushnuté commity ve všech větvích (`Git.unpushed_total`)
    dirty: int = 0  # změny ve sledovaných souborech (staged, modified, conflicted)
    files: list[str] = field(default_factory=list)  # soubory, které fast-forward změní
    kept: list[str] = field(default_factory=list)  # přestanou se verzovat, na disku zůstanou
    reason: str | None = None  # proč nejde rychle dohnat (None = jde)
    fetch_error: str | None = None

    @property
    def can_fast_forward(self) -> bool:
        return self.state == "behind" and self.reason is None


def overwrite_clash(git: Git, files: list[str]) -> list[str]:
    """Soubory z `files`, které leží na nesledovaných či ignorovaných cestách pracovního stromu."""
    changed = set(git.status().paths)  # status vrací i nesledované (soubory i „dir/“)
    # ignorované soubory (např. lokální .env) by fast-forward přepsal bez varování
    ignored = git.run(
        "ls-files", "-z", "--others", "--ignored", "--exclude-standard", "--directory", check=False
    )
    changed.update(p for p in ignored.split("\0") if p)
    return sorted(
        f for f in files for u in changed if f == u or (u.endswith("/") and f.startswith(u))
    )


def kept_files(git: Git, old: str, new: str, *, after: bool = False) -> list[str]:
    """Soubory, které commity `old..new` přestávají verzovat a zároveň ignorují.

    Přesně to dělá oprava `env-committed` (`git rm --cached` + řádek v `.gitignore`): soubor má
    zůstat na disku. Fast-forward by ho ale smazal, proto ho `restore_files` vrátí (#198).
    `after=False` předpovídá podle `.gitignore` z `new` (náhled), `after=True` platí po
    fast-forwardu podle pracovního stromu."""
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
    """Vytvoří chybějící složky k `target` po jedné úrovni; žádná nesmí být symlink ani vést
    mimo `root` (jinak se nic nevytvoří a vrátí False)."""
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
    """Vrátí na disk soubory z commitu `old`, které po fast-forwardu chybí. Nic nepřepíše:
    existující soubor (i symlink) zůstane. Obnoví se jen běžné soubory, s právy jen pro
    vlastníka (bývají v nich tajemství). Vrací obnovené cesty."""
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
                continue  # složka je symlink nebo vede mimo repo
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
    return _(
        "Přestanou se verzovat a zůstanou na disku (repo-doctor je po merge obnoví z původního commitu): {files}"
    ).format(files=", ".join(files[:10]))


def restored_note(files: list[str]) -> str:
    return _("Vráceno na disk (už se neverzuje, je v .gitignore): {files}").format(
        files=", ".join(files[:10])
    )


def _plan_reason(git: Git, st: SyncStatus) -> str | None:
    if st.state != "behind":
        return {
            "clean": _("už je aktuální"),
            "ahead": _("má jen nepushnuté commity – nic k dohnání"),
            "diverged": _(
                "rozdělená historie – vyřeš ručně (merge/rebase), repo-doctor jen fast-forward"
            ),
            "no-upstream": _("větev nesleduje žádnou vzdálenou větev"),
            "detached": _("není na větvi (detached HEAD)"),
            "untrusted": _("repo patří jinému uživateli – nic se nemění"),
        }.get(st.state, "stav repa nejde zjistit")
    if st.dirty:
        return _("necommitnuté změny ve sledovaných souborech ({dirty})").format(dirty=st.dirty)
    if not git.worktree_is_path():
        return _("pracovní strom repa je jinde než repo (core.worktree) – nic se nemění")
    if any(k.startswith(("filter.", "merge.")) for k, _ in git.hardening_pairs()):
        return _("repo má vlastní filtry/drivery v .git/config – dohnat ručně (git pull --ff-only)")
    clash = overwrite_clash(git, st.files)
    if clash:
        return _("nesledované nebo ignorované soubory by se přepsaly: {files}").format(
            files=", ".join(clash[:3])
        )
    return None


def status(path: Path, *, fetch: bool = False) -> SyncStatus:
    """Stav repa vůči sledované větvi (volitelně po `git fetch`, pravidla sítě z 0.1.4/0.2.0)."""
    git = Git(path)
    st = SyncStatus(path=path, name=path.name, state="error")
    try:
        if git.dubious_ownership():
            st.state, st.reason = "untrusted", _("repo patří jinému uživateli – nic se nemění")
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
            # stejný výpočet jako sken (RepoState.ahead/behind) – přehled a Synchronizace se
            # tak u téhož stavu refů shodnou (#285)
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
    """Přepíše stav repa ze skenu živým stavem ze Synchronizace (po fetch či dohnání).

    Přehled jinak ukazoval čísla z doby skenu a se Synchronizací se rozcházel (#285)."""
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
    updated: list[tuple[Path, int]] = field(default_factory=list)  # (repo, počet commitů)
    skipped: list[tuple[Path, str]] = field(default_factory=list)
    restored: list[tuple[Path, list[str]]] = field(default_factory=list)  # vrácené na disk


def fast_forward(paths: list[Path]) -> SyncResult:
    """Dohnání fast-forwardem. Stav každého repa se těsně předtím ověří znovu (bez fetch)."""
    result = SyncResult()
    for path in paths:
        st = status(path)
        if not st.can_fast_forward:
            result.skipped.append((path, st.reason or "nejde dohnat"))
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
