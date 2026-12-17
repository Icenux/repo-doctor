"""Tajemství v aktuálních souborech a v historii, commitnuté citlivé soubory."""

from __future__ import annotations

import dataclasses
import math
import re
import shlex
import subprocess
import time
from collections.abc import Callable, Iterable, Iterator
from datetime import UTC, datetime
from pathlib import PurePosixPath
from typing import Any

from repo_doctor.checks.base import Check, RepoContext, register
from repo_doctor.checks.supply_chain import is_build_wrapper
from repo_doctor.czech import plural
from repo_doctor.gitwrap import GitError, GitTimeout
from repo_doctor.i18n import N_, _
from repo_doctor.models import Category, FileChange, Finding, Patch, Severity
from repo_doctor.secrets_scan import (
    GITLEAKS_SUPPLEMENT,
    SecretMatch,
    gitleaks_available,
    is_skipped_path,
    parse_log_patch,
    run_gitleaks,
    scan_har,
    scan_line,
    scan_notebook,
    scan_text,
)

# společné volby `git log -p` pro sken historie (žádné filtry ani externí diff z konfigurace repa)
LOG_PATCH_ARGS = (
    "-p",
    "-U0",
    "--no-color",
    "--no-textconv",
    "--no-ext-diff",
    "--no-renames",
    "--format=%x00commit %H %ct",
)
# Archivy a balíčky: obsah skener nerozbaluje, jen upozorní, že je neprošel.
ARCHIVE_EXT = (
    ".zip", ".tar", ".tgz", ".gz", ".bz2", ".xz", ".zst", ".7z", ".rar",
    ".jar", ".war", ".ear", ".apk", ".aab", ".ipa", ".whl", ".egg", ".nupkg", ".deb", ".rpm",
)  # fmt: skip
# Notebook a HAR bývají větší kvůli obrázkům a odpovědím; čtou se do násobku `max_file_kb`.
STRUCTURED_LIMIT_FACTOR = 16
UNSCANNED_SHOWN = 5


def _to_finding(check: Check, m: SecretMatch, *, history: bool) -> Finding:
    when = datetime.fromtimestamp(m.commit_ts, UTC) if m.commit_ts else None
    if m.source == "message" and m.commit:
        msg = _("{kind} ve zprávě commitu {commit}").format(kind=m.kind, commit=m.commit[:7])
    elif m.source == "tag":
        msg = _("{kind} v anotaci tagu {tag}").format(kind=m.kind, tag=m.ref or "?")
    elif m.source == "stash":
        msg = _("{kind} ve stashi {stash} · {path}").format(
            kind=m.kind, stash=m.ref or "stash", path=m.path
        )
    elif m.source == "unreachable" and m.commit:
        msg = _("{kind} v commitu mimo větve {commit} · {path}").format(
            kind=m.kind, commit=m.commit[:7], path=m.path
        )
    elif history and m.commit:
        msg = _("{kind} v commitu {commit} · {path}").format(
            kind=m.kind, commit=m.commit[:7], path=m.path
        )
    else:
        msg = _("{kind} v souboru {path}").format(kind=m.kind, path=m.path)
    finding = check.finding(
        msg,
        path=m.path or None,
        line=m.line or None,
        commit=m.commit if history else None,
        commit_date=when,
        snippet=m.masked,
        kind=m.kind,
        key=f"{m.rule}:{m.fingerprint}",
        rule=m.rule,
    )
    if m.source:
        finding.data["source"] = m.source
    return finding


def _drop_fakes(repo: RepoContext, matches: list[SecretMatch]) -> list[SecretMatch]:
    """Odřízne zjevně vymyšlené hodnoty od gitleaksu; jejich otisky si zapamatuje pro report."""
    if not repo.config.hide_fake_secrets:
        return matches
    repo.hidden_fakes.update(m.fingerprint for m in matches if m.fake)
    return [m for m in matches if not m.fake]


@register
class SecretsTree(Check):
    id = "secrets-tree"
    title = N_("Tajemství v aktuálních souborech")
    severity = Severity.HIGH
    category = Category.SECURITY

    def run(self, repo: RepoContext) -> list[Finding]:
        too_large: list[str] = []
        if gitleaks_available():
            # gitleaks má limit v celých MB; větší soubory přeskočí a hlásí se stejně jako
            # u vestavěného skeneru
            max_mb = max(1, math.ceil(repo.config.limits.max_file_kb / 1024))
            try:
                matches = run_gitleaks(
                    repo.path,
                    history=False,
                    timeout=repo.config.limits.history_timeout_s,
                    max_mb=max_mb,
                )
            except subprocess.TimeoutExpired:
                return [self.incomplete(_("gitleaks nestihl proběhnout v časovém limitu"))]
            allowed = set(repo.all_files)
            matches = _drop_fakes(repo, [m for m in matches if m.path in allowed])
            for rel in repo.all_files:
                # gitleaks čte notebooky a HAR jako surový JSON – buňky a hlavičky projdeme sami
                if rel.lower().endswith((".ipynb", ".har")):
                    text = self._read(repo, rel)
                    if text is not None:
                        scan = scan_notebook if rel.lower().endswith(".ipynb") else scan_har
                        matches.extend(scan(text, rel))
                    elif _binary(repo, rel) is False:
                        too_large.append(rel)
                elif is_skipped_path(rel):
                    continue
                elif _size(repo, rel) > max_mb * 1024 * 1024:
                    if _binary(repo, rel) is False:
                        too_large.append(rel)
                elif (text := self._read(repo, rel)) is not None:
                    # pravidla, která gitleaks nemá (heslo v connection stringu…)
                    matches.extend(scan_text(text, rel, only=GITLEAKS_SUPPLEMENT))
        else:
            matches = []
            for rel in repo.all_files:
                if is_skipped_path(rel):
                    continue
                text = self._read(repo, rel)
                if text:
                    matches.extend(scan_text(text, rel))
                elif text is None and _binary(repo, rel) is False:
                    too_large.append(rel)  # textový soubor vynechaný kvůli velikosti
        seen: set[tuple[str, str]] = set()
        findings = []
        for m in matches:
            if (m.fingerprint, m.path) in seen:
                continue
            seen.add((m.fingerprint, m.path))
            findings.append(_to_finding(self, m, history=False))
        # podle přípony a obsahu: textový soubor `x.deb` je obyčejný text, ne balíček
        archives = [
            rel
            for rel in repo.all_files
            if rel.lower().endswith(ARCHIVE_EXT)
            and not is_build_wrapper(rel)  # jar Gradle/Maven wrapperu tajemství neobsahuje
            and _binary(repo, rel) is True
        ]
        if archives:
            findings.append(
                self.incomplete(
                    _("archivy a balíčky se neprohledávají ({count}): {files}").format(
                        count=len(archives), files=_shown(archives)
                    ),
                    part="archives",
                )
            )
        if too_large:
            findings.append(
                self.incomplete(
                    _("soubory nad limit {limit} kB se neprohledaly ({count}): {files}").format(
                        limit=repo.config.limits.max_file_kb,
                        count=len(too_large),
                        files=_shown(too_large),
                    ),
                    part="too-large",
                )
            )
        return findings

    @staticmethod
    def _read(repo: RepoContext, rel: str) -> str | None:
        limit = None
        if rel.lower().endswith((".ipynb", ".har")):
            limit = repo.config.limits.max_file_kb * STRUCTURED_LIMIT_FACTOR
        return repo.read_text(rel, limit)


def _binary(repo: RepoContext, rel: str) -> bool | None:
    """Binární obsah (NUL v prvních 8 KiB); None pro chybějící soubor nebo symlink."""
    target = repo.path / rel
    try:
        if not target.is_file() or target.is_symlink():
            return None
        with target.open("rb") as fh:
            return b"\0" in fh.read(8192)
    except OSError:
        return None


def _size(repo: RepoContext, rel: str) -> int:
    try:
        target = repo.path / rel
        return 0 if target.is_symlink() else target.stat().st_size
    except OSError:
        return 0


def _stash_commits(repo: RepoContext) -> set[str]:
    """Commity všech stashů včetně indexu a nesledovaných souborů (2. a 3. rodič)."""
    try:
        out = repo.git.run("log", "-g", "--format=%H %P", "refs/stash", "--", check=False)
    except GitError:
        return set()
    shas: set[str] = set()
    for line in out.splitlines():
        stash, *parents = line.split()
        shas.update([stash, *parents[1:3]])
    return shas


def _shown(paths: list[str]) -> str:
    shown = ", ".join(paths[:UNSCANNED_SHOWN])
    rest = len(paths) - UNSCANNED_SHOWN
    if rest > 0:
        shown += " " + plural(rest, _("a {n} další"), _("a {n} další"), _("a {n} dalších")).format(
            n=rest
        )
    return shown


@register
class SecretsHistory(Check):
    id = "secrets-history"
    title = N_("Tajemství v historii commitů")
    severity = Severity.HIGH
    category = Category.SECURITY

    def run(self, repo: RepoContext) -> list[Finding]:
        if repo.head is None and not repo.git.branches():
            return []
        timeout = repo.config.limits.history_timeout_s
        deadline = time.monotonic() + timeout
        complete = True
        matches: list[SecretMatch] = []
        if gitleaks_available():
            try:
                matches = run_gitleaks(repo.path, history=True, timeout=timeout)
            except subprocess.TimeoutExpired:
                return [self.incomplete(_("gitleaks nestihl projít historii v časovém limitu"))]
            # gitleaks prochází i refs/stash jako obyčejnou historii; stashe projde vestavěný
            # skener sám a označí je zdrojem „stash“ (jinak by nález vypadal jako z větve)
            if not repo.hosting_only and (stashes := _stash_commits(repo)):
                matches = [m for m in matches if m.commit not in stashes]
            matches = _drop_fakes(repo, matches)
        steps: list[Callable[[], Iterator[SecretMatch]]] = []
        if not gitleaks_available():
            # stash projde zvlášť (i starší položky a změny v pracovním stromu)
            steps.append(lambda: self._log_patch(repo, ("--exclude=refs/stash", "--all"), deadline))
        if not repo.hosting_only:
            steps.append(lambda: self._stashes(repo, deadline))
            # commity jen v reflogu (amend, reset, zahozená větev) a úplně nedosažitelné;
            # gitleaks je nevidí, projde je vestavěný skener
            steps.append(
                lambda: self._log_patch(
                    repo, ("--reflog", "--not", "--all"), deadline, source="unreachable"
                )
            )
            steps.append(lambda: self._unreachable(repo, deadline))
        steps.append(lambda: self._messages(repo, deadline))
        steps.append(lambda: self._tags(repo, deadline))
        for step in steps:
            try:
                matches.extend(step())  # při vypršení limitu zůstanou dosud nalezené
            except GitTimeout:
                complete = False
                break
            except GitError:
                continue
        # Historie větví jde první a od nejnovějšího: poslední výskyt = commit, který tajemství
        # přidal. Nález z větví má přednost před stashem, reflogem, zprávou či tagem.
        by_fp: dict[str, SecretMatch] = {}
        for m in matches:
            first = by_fp.get(m.fingerprint)
            if first is None or (not m.source and not first.source):
                by_fp[m.fingerprint] = m
        findings = [_to_finding(self, m, history=True) for m in by_fp.values()]
        if not complete:
            findings.append(
                self.incomplete(
                    _("historie neprošla celá za {timeout:g} s").format(timeout=timeout)
                )
            )
        return findings

    @staticmethod
    def _remaining(deadline: float) -> float:
        left = deadline - time.monotonic()
        if left <= 0:
            raise GitTimeout(("log",), 0)
        return left

    def _log_patch(
        self, repo: RepoContext, revs: Iterable[str], deadline: float, *, source: str = ""
    ) -> Iterator[SecretMatch]:
        lines = repo.git.stream_lines(
            "log", *LOG_PATCH_ARGS, *revs, timeout=self._remaining(deadline)
        )
        for m in parse_log_patch(lines):
            yield _with(m, source=source) if source else m

    def _unreachable(self, repo: RepoContext, deadline: float) -> Iterator[SecretMatch]:
        """Commity, na které neukazuje větev, tag ani reflog (git fsck, jen čtení)."""
        out = repo.git.run(
            "fsck", "--unreachable", "--connectivity-only", "--no-progress",
            timeout=self._remaining(deadline), check=False,
        )  # fmt: skip
        shas = [
            parts[2]
            for line in out.splitlines()
            if len(parts := line.split()) == 3 and parts[:2] == ["unreachable", "commit"]
        ]
        for start in range(0, len(shas), 200):
            batch = shas[start : start + 200]
            yield from self._log_patch(
                repo, ("--no-walk=unsorted", *batch), deadline, source="unreachable"
            )

    def _stashes(self, repo: RepoContext, deadline: float) -> Iterator[SecretMatch]:
        """Všechny stashe: změny v pracovním stromu, index i nesledované soubory (`-u`)."""
        out = repo.git.run(
            "log", "-g", "--format=%H %P%x00%gd", "refs/stash", "--",
            timeout=self._remaining(deadline), check=False,
        )  # fmt: skip
        for line in out.splitlines():
            shas, _sep, ref = line.partition("\0")
            stash, *parents = shas.split()
            # stash je merge: proti 1. rodiči = pracovní strom; 2. rodič = index, 3. = nesledované
            revs = [stash, *parents[1:3]]
            lines = repo.git.stream_lines(
                "log", *LOG_PATCH_ARGS, "-m", "--first-parent", "--no-walk=unsorted", *revs,
                timeout=self._remaining(deadline),
            )  # fmt: skip
            for m in parse_log_patch(lines):
                yield _with(m, source="stash", ref=ref or None, commit=None)

    def _messages(self, repo: RepoContext, deadline: float) -> Iterator[SecretMatch]:
        args = ["log", "--all", "--format=%x00commit %H %ct%n%B"]
        if not repo.hosting_only:
            args.insert(2, "--reflog")
        lines = repo.git.stream_lines(*args, timeout=self._remaining(deadline))
        yield from _scan_messages(lines)

    def _tags(self, repo: RepoContext, deadline: float) -> Iterator[SecretMatch]:
        """Texty anotovaných tagů (u lehkých tagů je jen zpráva commitu, ta už prošla)."""
        out = repo.git.run(
            "for-each-ref", "refs/tags",
            "--format=%00tag %(objecttype) %(objectname) %(creatordate:unix) %(refname:short)%0a%(contents)",
            timeout=self._remaining(deadline), check=False,
        )  # fmt: skip
        tag: str | None = None
        ts: int | None = None
        for line in out.splitlines():
            if line.startswith("\0tag "):
                parts = line[5:].split(" ", 3)
                annotated = len(parts) == 4 and parts[0] == "tag"
                tag = parts[3] if annotated else None
                ts = int(parts[2]) if annotated and parts[2].isdigit() else None
                continue
            if tag is None:
                continue
            for m in scan_line(line, "", 0):
                yield _with(m, source="tag", ref=tag, commit_ts=ts)


def _with(m: SecretMatch, **changes: Any) -> SecretMatch:
    return dataclasses.replace(m, **changes)


def _scan_messages(lines: Iterable[str]) -> Iterator[SecretMatch]:
    """Zprávy commitů z `git log --format=%x00commit %H %ct%n%B`."""
    commit: str | None = None
    ts: int | None = None
    for line in lines:
        if line.startswith("\0commit "):
            parts = line[8:].split()
            commit = parts[0] if parts else None
            ts = int(parts[1]) if len(parts) > 1 and parts[1].isdigit() else None
            continue
        if commit is None or len(line) > 4000:
            continue
        for m in scan_line(line, "", 0):
            yield _with(m, source="message", commit=commit, commit_ts=ts)


SENSITIVE_NAMES = frozenset(
    {
        ".env",
        "id_rsa",
        "id_dsa",
        "id_ecdsa",
        "id_ed25519",
        "credentials.json",
        "credentials",  # i .aws/credentials
        ".htpasswd",
        ".netrc",
        ".pgpass",
        ".pypirc",
        "secrets.yml",
        "secrets.yaml",
        "service-account.json",
        "terraform.tfvars",
        ".git-credentials",
        ".npmrc.secret",
        "kubeconfig",
    }
)
SENSITIVE_EXT = (
    ".pem",
    ".key",
    ".p12",
    ".pfx",
    ".jks",
    ".keystore",
    ".kdbx",
    ".ovpn",
    ".asc.key",
    ".tfstate",
    ".tfstate.backup",
    ".kubeconfig",
)
# soubory, které jdou do .gitignore obecným vzorem (ne jen cestou k nalezenému souboru)
IGNORE_PATTERNS: tuple[tuple[str, str], ...] = (
    (".tfstate", "*.tfstate"),
    (".tfstate.backup", "*.tfstate.backup"),
    (".kdbx", "*.kdbx"),
    (".pfx", "*.pfx"),
    (".p12", "*.p12"),
    (".jks", "*.jks"),
    (".keystore", "*.keystore"),
)
HISTORY_NAMES = frozenset({".bash_history", ".zsh_history", ".sh_history", ".histfile"})
IGNORE_NAMES = frozenset({".git-credentials", ".pypirc", ".netrc", ".pgpass"}) | HISTORY_NAMES
SAFE_SUFFIXES = (".example", ".sample", ".template", ".dist", ".tmpl", ".defaults")
# veřejné části: cert.pem, ca.pem, fullchain.pem, server-cert.pem, ca_bundle.pem… (celá slova)
SAFE_PUBLIC = re.compile(
    r"(?i)(?:^|[._-])(public|pub|cert|crt|chain|fullchain|ca|bundle)(?:[._-]|$)"
)
# .npmrc s tokenem: `_authToken=…` / `_auth=…`, kromě odkazu na proměnnou prostředí `${NPM_TOKEN}`
NPMRC_AUTH = re.compile(r"(?m)^\s*(?:\S*:)?_(?:authToken|auth|password)\s*=\s*(?!\$\{)\S")
DOCKER_AUTH = re.compile(r'"(?:auth|identitytoken)"\s*:\s*"[^"$]+')
WIREGUARD_KEY = re.compile(r"(?mi)^\s*PrivateKey\s*=\s*\S")
# databáze a dumpy: přípona → (práh velikosti v bajtech, závažnost)
DUMP_EXT: dict[str, tuple[int, Severity]] = {
    ".sql": (1024 * 1024, Severity.LOW),
    ".dump": (64 * 1024, Severity.MEDIUM),
    ".sqlite": (64 * 1024, Severity.MEDIUM),
    ".sqlite3": (64 * 1024, Severity.MEDIUM),
    ".db": (64 * 1024, Severity.MEDIUM),
}
DUMP_SAFE_NAMES = frozenset({"thumbs.db"})
DUMP_SAFE_DIRS = frozenset({"migrations", "migration", "schema", "schemas"})


def _safe_name(lowered: str) -> bool:
    return lowered.endswith(SAFE_SUFFIXES) or ".example" in lowered


def is_sensitive_file(path: str) -> bool:
    """Citlivý soubor podle samotného názvu (bez čtení obsahu)."""
    p = PurePosixPath(path)
    lowered = p.name.lower()
    if _safe_name(lowered):
        return False
    if lowered in SENSITIVE_NAMES or lowered in HISTORY_NAMES:
        return True
    if lowered.startswith(".env.") or lowered.endswith(".env"):
        return True
    parts = [part.lower() for part in p.parts]
    if parts[-2:] == [".kube", "config"]:
        return True
    if lowered.endswith(SENSITIVE_EXT):
        stem = lowered.rsplit(".", 1)[0]
        return lowered.endswith((".tfstate", ".tfstate.backup")) or not SAFE_PUBLIC.search(stem)
    return False


def _content_sensitive(repo: RepoContext, path: str) -> bool:
    """Soubory, které jsou citlivé jen s přihlašovacími údaji uvnitř (.npmrc, Docker, WireGuard)."""
    p = PurePosixPath(path)
    lowered = p.name.lower()
    if _safe_name(lowered):
        return False
    if lowered == ".npmrc":
        pattern = NPMRC_AUTH
    elif lowered == "config.json" and p.parent.name.lower() == ".docker":
        pattern = DOCKER_AUTH
    elif lowered.endswith(".conf"):  # WireGuard: wg0.conf apod.
        pattern = WIREGUARD_KEY
    else:
        return False
    text = repo.read_text(path)
    if text is None:
        return False
    if pattern is WIREGUARD_KEY and "[interface]" not in text.lower():
        return False
    return bool(pattern.search(text))


def _dump_severity(repo: RepoContext, path: str) -> Severity | None:
    """Dump nebo databáze nad prahem velikosti (malé soubory bývají schéma nebo prázdná DB)."""
    p = PurePosixPath(path)
    lowered = p.name.lower()
    rule = DUMP_EXT.get(p.suffix.lower())
    if rule is None or lowered in DUMP_SAFE_NAMES or _safe_name(lowered):
        return None
    if any(part.lower() in DUMP_SAFE_DIRS for part in p.parts[:-1]):
        return None
    try:
        size = (repo.path / path).stat().st_size
    except OSError:
        return None
    threshold, severity = rule
    return severity if size >= threshold else None


def ignore_entry(path: str) -> str:
    """Řádek do .gitignore: obecný vzor pro jednoznačné typy souborů, jinak cesta k souboru."""
    lowered = PurePosixPath(path).name.lower()
    if lowered in IGNORE_NAMES:
        return lowered
    for suffix, pattern in IGNORE_PATTERNS:
        if lowered.endswith(suffix):
            return pattern
    return "/" + path


@register
class EnvCommitted(Check):
    id = "env-committed"
    title = N_("Commitnutý citlivý soubor")
    severity = Severity.HIGH
    category = Category.SECURITY
    fixable = True

    def run(self, repo: RepoContext) -> list[Finding]:
        findings: list[Finding] = []
        for path in repo.tracked_files:
            name = PurePosixPath(path).name.lower()
            if is_sensitive_file(path) or _content_sensitive(repo, path):
                severity = Severity.MEDIUM if name in HISTORY_NAMES else None
                msg = _("{path} je v gitu – soubor s tajemstvími nemá být verzovaný")
            elif (dump := _dump_severity(repo, path)) is not None:
                severity = dump
                msg = _("{path} je v gitu – databáze nebo dump často obsahuje osobní údaje a hesla")
            else:
                continue
            findings.append(
                self.finding(msg.format(path=path), severity=severity, path=path, key=path)
            )
        return findings

    def fix(self, repo: RepoContext, findings: list[Finding]) -> Patch | None:
        paths = sorted({f.location.path for f in findings if f.location.path})
        if not paths:
            return None
        entries = list(dict.fromkeys(ignore_entry(p) for p in paths))
        changes = [
            FileChange(
                path=".gitignore",
                action="append",
                content="\n".join(entries),
                header=_("# repo-doctor: citlivé soubory ({now:%Y-%m-%d})").format(now=repo.now),
                old=repo.read_text(".gitignore"),
            )
        ]
        changes += [FileChange(path=p, action="untrack", old=None) for p in paths]
        head = (repo.git.rev_parse("HEAD") or "HEAD")[:12]
        # git při merge nebo checkoutu větve, která soubor přestává verzovat, soubor z disku
        # smaže – lokální merge a Synchronizace repo-doctoru ho vrátí, jinak to řekneme (#198)
        restore = _(
            "Po merge opravné větve git soubory z disku smaže. Lokální merge a Synchronizace v repo-doctoru je vrátí samy, po git pull, merge nebo checkoutu jinde je obnov: {cmds}"
        ).format(
            cmds="; ".join(
                f"git show {shlex.quote(head + ':' + p)} > {shlex.quote(p)}" for p in paths
            )
        )
        return Patch(
            check_id=self.id,
            title=_("Přestat verzovat citlivé soubory"),
            summary="git rm --cached "
            + " ".join(paths)
            + _(" (v gitu se smažou, soubory v pracovním stromu zůstanou)"),
            details=restore,
            changes=changes,
            notes=[
                _(
                    "Tajemství z těchto souborů zůstávají v historii – považuj je za prozrazená a rotuj je."
                ),
                restore,
            ],
        )


def _fp(f: Finding) -> str | None:
    """Otisk tajemství z klíče `pravidlo:otisk` (nálezy secrets-tree a secrets-history)."""
    key = f.key or ""
    return key.split(":", 1)[1] if ":" in key else None


# nálezy jiných kontrol, které popisují samotné tajemství na řádku (ne jiný problém téhož
# řádku jako `curl -k` nebo `chmod 777`) – jen ty jde sloučit s nálezem secrets-tree
_SECRET_KEY_PARTS = {
    "docker-hygiene": (":ENV:", ":ARG:"),
    "iac-risks": (":var-secret:", ":plain-secret:"),
    "python-risks": (":secret-key:",),
}


def _same_secret(f: Finding) -> bool:
    parts = _SECRET_KEY_PARTS.get(f.check_id, ())
    return any(p in (f.key or "") for p in parts)


def merge_duplicates(findings: list[Finding]) -> list[Finding]:
    """Jedno tajemství = jeden nález (#195). Volá se po allowlistu, takže klíče i otisky
    nálezů zůstávají stejné a záznamy v allowlistu platí dál.

    - `secrets-history` se stejným otiskem jako `secrets-tree` se nehlásí zvlášť; nález ve
      stromu dostane `in_history_since` (commit, který tajemství přidal).
    - Jiná bezpečnostní kontrola na stejném řádku jako `secrets-tree` (např. `ENV` s heslem
      v Dockerfile u `docker-hygiene`) se sloučí do nálezu ve stromu (`also_reported_by`),
      aby se do počtu i skóre započítala jednou.
    """
    tree = [f for f in findings if f.check_id == "secrets-tree" and _fp(f)]
    if not tree:
        return findings
    by_fp = {_fp(f): f for f in tree}
    by_line = {(f.location.path, f.location.line): f for f in tree if f.location.line}
    extra: dict[int, dict[str, str | int | list[str]]] = {}
    also: dict[int, list[str]] = {}
    drop: set[int] = set()
    for i, f in enumerate(findings):
        if f.check_id == "secrets-history" and (t := by_fp.get(_fp(f))) is not None:
            drop.add(i)
            data = extra.setdefault(id(t), {})
            if f.location.commit and not f.data.get("source"):
                since = f.location.commit[:7]
                if f.location.commit_date:
                    since += f" ({f.location.commit_date:%Y-%m-%d})"
                data["in_history_since"] = since
            else:
                data.setdefault("in_history_since", str(f.data.get("source") or "?"))
        elif (
            _same_secret(f)
            and f.location.line
            and (t := by_line.get((f.location.path, f.location.line))) is not None
            and f.severity.rank <= t.severity.rank
        ):
            drop.add(i)
            also.setdefault(id(t), []).append(f"{f.check_id}: {f.message}")
    out: list[Finding] = []
    for i, f in enumerate(findings):
        if i in drop:
            continue
        if id(f) in also:
            extra.setdefault(id(f), {})["also_reported_by"] = also[id(f)]
        if id(f) in extra:
            f = f.model_copy(update={"data": {**f.data, **extra[id(f)]}})
        out.append(f)
    return out
