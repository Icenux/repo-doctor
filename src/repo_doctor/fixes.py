"""Opravy: plánování (bez jakékoli změny) a aplikace do nové branche.

Aplikace nikdy nesahá na pracovní strom, index ani aktuální branch: commity se staví
v dočasném indexu (`GIT_INDEX_FILE`) přes `hash-object`/`write-tree`/`commit-tree`
a nakonec se vytvoří nová branch `repo-doctor/fixes-<datum>`. Nic se nepushuje.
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
from repo_doctor.i18n import _
from repo_doctor.models import Finding, LocalAction, Patch

BRANCH_PREFIX = "repo-doctor/fixes-"
MAX_UNTRACK_LINES = 20  # náhled: víc souborů, které se přestanou verzovat, se jen sečte


class FixRefused(Exception):
    """Opravu nelze bezpečně provést; zpráva vysvětluje proč."""


@dataclass
class ApplyResult:
    branch: str | None  # None, pokud se nic necommitovalo (jen lokální akce)
    commits: list[tuple[str, str]] = field(default_factory=list)  # (check_id, sha)
    notes: list[str] = field(default_factory=list)
    local: list[str] = field(default_factory=list)  # popisy provedených lokálních akcí
    # vybrané opravy, které nic nezměnily (soubor už je v pořádku) – (check_id, název)
    unchanged: list[tuple[str, str]] = field(default_factory=list)


def unchanged_note(result: ApplyResult) -> str | None:
    """Věta o vybraných opravách, které nic nezměnily (#192) – jinak by se tiše ztratily."""
    if not result.unchanged:
        return None
    names = ", ".join(f"{title} ({check_id})" for check_id, title in result.unchanged)
    return _("Beze změny, soubor už je v pořádku: {names}").format(names=names)


def render_diff(patch: Patch) -> str:
    out: list[str] = []
    for action in patch.local:
        if action.kind == "git_config":
            out.append(_("--- .git/config (jen lokálně, nic se necommituje)\n+++ .git/config\n"))
            out.append(f"@@ [{action.key.split('.', 1)[0]}] @@\n")
            if action.display_old is not None:
                out.append(f"-{action.key} = {action.display_old}\n")
            out.append(f"+{action.key} = {action.display_new or action.value}\n")
        else:
            out.append(
                _("--- /dev/null\n+++ .git/hooks/{key} (jen lokálně, spustitelný)\n").format(
                    key=action.key
                )
            )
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
                _(
                    "--- a/{path}\n+++ /dev/null\n@@ odstraněno z gitu (soubor na disku zůstává) @@\n"
                ).format(path=change.path)
            )
            continue
        old_lines = (change.old or "").splitlines(keepends=True)
        new_lines = new.splitlines(keepends=True)
        from_name = f"a/{change.path}" if change.old is not None else "/dev/null"
        out.extend(difflib.unified_diff(old_lines, new_lines, from_name, f"b/{change.path}"))
        if out and not out[-1].endswith("\n"):
            out[-1] += "\n"
    if untracked > MAX_UNTRACK_LINES:
        out.append(
            _("… a dalších {n} souborů se přestane verzovat (na disku zůstávají)\n").format(
                n=untracked - MAX_UNTRACK_LINES
            )
        )
    return "".join(out)


def render_diff_all(patches: list[Patch]) -> str:
    """Náhled více oprav za sebou (CLI, MCP)."""
    return "".join(render_diff(p) for p in patches)


@dataclass
class Blocked:
    """Kontrola má nálezy označené jako opravitelné, ale oprava nejde udělat (#201)."""

    check_id: str
    reasons: list[str]
    findings: list[Finding]


@dataclass
class Plan:
    patches: list[Patch]
    blocked: list[Blocked] = field(default_factory=list)


GITIGNORE_FIRST = frozenset({"gitignore-missing", "gitignore-incomplete"})


def plan_all(repo: RepoContext, findings: list[Finding]) -> Plan:
    """Patche pro opravitelné nálezy a kontroly, u kterých oprava nevznikla (s důvodem).

    Nic nezapisuje. Patch bez změn je jen nosič důvodu (`notes`), proč opravu udělat nejde.
    """
    grouped: dict[str, list[Finding]] = defaultdict(list)
    for f in findings:
        if f.fixable:
            grouped[f.check_id].append(f)
    result = Plan(patches=[])
    # základní .gitignore napřed: obecné vzory (`.env`) pak pokryjí konkrétní cesty
    # z dalších oprav (`/.env`) a ty se do souboru nepřidají (#213)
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
                Blocked(check_id, reasons or [_("oprava se nedala připravit")], items)
            )
    return result


def plan(repo: RepoContext, findings: list[Finding]) -> list[Patch]:
    """Vygeneruje patche pro opravitelné nálezy. Nic nezapisuje."""
    return plan_all(repo, findings).patches


def branch_name(git: Git, today: date) -> str:
    base = f"{BRANCH_PREFIX}{today:%Y-%m-%d}"
    name, n = base, 1
    while git.ref_exists(f"refs/heads/{name}"):
        n += 1
        name = f"{base}-{n}"
    return name


def preflight(git: Git) -> str:
    """Ověří, že opravu lze provést. Vrací SHA HEAD."""
    status = git.status()
    if status.dirty:
        raise FixRefused(
            _(
                "Repo má necommitnuté změny ({dirty} souborů). repo-doctor na ně nesahá – commitni je nebo ulož do stashe a zkus to znovu."
            ).format(dirty=status.dirty)
        )
    head = git.head_sha()
    if head is None:
        raise FixRefused(_("Repo zatím nemá žádný commit, není z čeho vytvořit větev."))
    return head


# Lokální změny, které léčba smí provést (nic jiného v `.git/config` nemění).
LOCAL_CONFIG_KEYS = frozenset({"user.email"})
LOCAL_HOOKS = frozenset({"pre-push"})


def apply(git: Git, patches: list[Patch], *, today: date | None = None) -> ApplyResult:
    """Soubory: větev s jedním commitem na kontrolu (pracovní strom ani HEAD se nemění).
    Lokální akce (`user.email`, hook pre-push) se zapíší jen do `.git/` repa."""
    if not patches:
        raise FixRefused(_("Nebyla vybrána žádná oprava."))
    if git.dubious_ownership():
        raise FixRefused(_("Repo patří jinému uživateli – repo-doctor ho nikdy nemění."))
    if len({p.check_id for p in patches}) != len(patches):
        raise FixRefused(_("Od každé kontroly jde vybrat jen jednu variantu opravy."))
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
        raise FixRefused(_("Vybrané opravy nic nemění (už jsou nejspíš aplikované)."))
    return result


def _apply_local(git: Git, action: LocalAction) -> None:
    if action.kind == "git_config":
        if action.key not in LOCAL_CONFIG_KEYS:
            raise FixRefused(_("Lokální nastavení {key} léčba neumí.").format(key=action.key))
        git.run("config", "--local", "--end-of-options", action.key, action.value)
        return
    if action.key not in LOCAL_HOOKS:
        raise FixRefused(_("Hook {key} léčba neinstaluje.").format(key=action.key))
    hooks = git.hooks_dir()
    target = hooks / action.key
    # cizí .git může hooks/ nebo hook podstrčit jako symlink (např. do ~/.local/bin)
    if hooks.is_symlink() or target.is_symlink():
        raise FixRefused(
            _("{target} je symlink – repo-doctor do něj nezapisuje.").format(target=target)
        )
    if hasattr(os, "getuid") and hooks.parent.stat().st_uid != os.getuid():
        raise FixRefused(
            _("{parent} patří jinému uživateli – hook se neinstaluje.").format(parent=hooks.parent)
        )
    if target.exists() and HOOK_MARKER not in target.read_text("utf-8", "replace"):
        raise FixRefused(
            _(
                "{target} už existuje (vlastní hook) – repo-doctor ho nepřepíše. Doplň do něj ručně: repo-doctor guard"
            ).format(target=target)
        )
    hooks.mkdir(exist_ok=True)
    fd = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o755)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        fh.write(action.value)
    target.chmod(0o755)


def would_commit(patches: list[Patch], read: Callable[[str], str | None]) -> list[bool]:
    """Pro každý patch, jestli při léčbě vznikne commit (stejné skládání jako `_apply_files`).

    `read(path)` vrací obsah souboru v HEAD (None = neexistuje). Bez zápisu, bez indexu –
    počet commitů v náhledu a potvrzení tak odpovídá výsledku (#199)."""
    overlay: dict[str, str | None] = {}
    created: set[str] = set()
    out: list[bool] = []
    for patch in patches:
        changed = False
        for change in patch.changes:
            if change.action == "untrack":  # sledovaný soubor – obsah netřeba číst
                changed = changed or overlay.get(change.path, "") is not None
                overlay[change.path] = None
                continue
            current = overlay[change.path] if change.path in overlay else read(change.path)
            new = change.result(current, created_in_batch=change.path in created)
            if new != current:
                changed = True
                if current is None and change.path not in overlay:
                    created.add(change.path)
            overlay[change.path] = new
        out.append(changed)
    return out


def _apply_files(git: Git, patches: list[Patch], result: ApplyResult, today: date) -> None:
    head = preflight(git)
    name = branch_name(git, today)
    result.branch = name
    overlay: dict[str, str | None] = {}
    created: set[str] = set()  # soubory, které v HEAD nejsou a založila je dřívější oprava
    parent = head
    with git.temp_index() as idx:
        idx.read_tree(head)
        tree = idx.write_tree()
        for patch in patches:
            untrack: list[str] = []  # odebrání ze sledování hromadně (#196: node_modules…)
            for change in patch.changes:
                if change.action == "untrack":
                    if overlay.get(change.path, "") is not None:
                        untrack.append(change.path)
                    overlay[change.path] = None
                    continue
                idx.remove_many(untrack)
                untrack = []
                if change.path in overlay:
                    current = overlay[change.path]
                else:
                    blob = git.show_file(head, change.path)
                    current = blob.decode("utf-8", "replace") if blob is not None else None
                new = change.result(current, created_in_batch=change.path in created)
                if new is None:
                    idx.remove(change.path)
                elif new != current:
                    idx.add_blob(change.path, git.hash_object(new.encode()))
                    if current is None and change.path not in overlay:
                        created.add(change.path)
                overlay[change.path] = new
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
    if not result.commits:
        result.branch = None
        return
    try:
        git.create_branch(name, parent)
    except GitError as err:  # pragma: no cover - závod s jiným procesem
        raise FixRefused(
            _("Branch {name} nelze vytvořit: {stderr}").format(name=name, stderr=err.stderr)
        ) from err
