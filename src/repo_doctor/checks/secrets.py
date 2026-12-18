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
from repo_doctor.models import Category, Confidence, FileChange, Finding, Patch, Severity
from repo_doctor.secrets_scan import (
    DEFAULT_DB_PASSWORDS,
    GENERIC_MIN_ENTROPY,
    GENERIC_MIN_LEN,
    SecretMatch,
    entropy,
    gitleaks_available,
    is_example_path,
    is_obvious_fake,
    is_skipped_path,
    match_confidence,
    merge_gitleaks,
    parse_log_patch,
    run_gitleaks,
    scan_binary,
    scan_line,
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
# Obrázky, zvuk, video, písma a PDF nad limit velikosti: tisknutelné úseky v nich tajemství
# nenesou (data jsou komprimovaná), takže je hlášení nekompletního skenu nevyjmenovává.
MEDIA_EXT = (
    ".png", ".jpg", ".jpeg", ".gif", ".webp", ".bmp", ".ico", ".icns", ".tif", ".tiff", ".avif",
    ".heic", ".psd", ".mp3", ".mp4", ".m4a", ".wav", ".ogg", ".flac", ".webm", ".mov", ".avi",
    ".mkv", ".woff", ".woff2", ".ttf", ".otf", ".eot", ".pdf",
)  # fmt: skip
# Notebook a HAR bývají větší kvůli obrázkům a odpovědím; čtou se do násobku `max_file_kb`.
STRUCTURED_LIMIT_FACTOR = 16
UNSCANNED_SHOWN = 5
# podíl limitu `history_timeout_s`, který smí v historii spotřebovat gitleaks (#285)
GITLEAKS_SHARE = 0.5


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
    if is_example_path(m.path):
        # #252: v návodu, příkladu nebo testu bývá ukázka – nižší jistota, nález zůstává
        msg += _(" (vypadá jako ukázka)")
    confidence = match_confidence(m.rule, m.path)
    finding = check.finding(
        msg,
        path=m.path or None,
        line=m.line or None,
        commit=m.commit if history else None,
        commit_date=when,
        snippet=m.masked,
        kind=m.kind,
        key=f"{m.rule}:{m.fingerprint}",
        # obecné pravidlo v ukázce (odhad) nesmí zůstat HIGH – v pásmu by se počítal jako MED
        # a v seznamu straší jako únik; formát poskytovatele zůstává HIGH i v návodu (#285)
        severity=Severity.LOW if confidence is Confidence.GUESS else None,
        confidence=confidence,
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
        # vestavěný skener běží vždy – jeho pravidla platí s gitleaksem i bez něj (#266)
        matches: list[SecretMatch] = []
        for rel in repo.all_files:
            if is_skipped_path(rel):
                continue
            text = self._read(repo, rel)
            if text:
                matches.extend(scan_text(text, rel))
                continue
            if text is not None:
                continue  # prázdný soubor
            binary = _binary(repo, rel)
            if binary is False:
                too_large.append(rel)  # textový soubor vynechaný kvůli velikosti
            elif binary and not _is_archive(repo, rel):
                # binárka mimo archivy: tisknutelné úseky jako `strings` (#266)
                data = _read_bytes(repo, rel, repo.config.limits.max_file_kb * 1024)
                if data is not None:
                    matches.extend(scan_binary(data, rel))
                elif not rel.lower().endswith(MEDIA_EXT):
                    too_large.append(rel)
        incomplete: list[Finding] = []
        if gitleaks_available():
            # gitleaks má limit v celých MB; větší soubory přeskočí a hlásí se stejně jako
            # u vestavěného skeneru
            max_mb = max(1, math.ceil(repo.config.limits.max_file_kb / 1024))
            try:
                found = run_gitleaks(
                    repo.path,
                    history=False,
                    timeout=repo.config.limits.history_timeout_s,
                    max_mb=max_mb,
                    # jen soubory, které prochází vestavěný skener – ne ignorované složky (#285)
                    files=repo.all_files,
                )
            except subprocess.TimeoutExpired:
                found = []
                incomplete.append(
                    self.incomplete(_("gitleaks nestihl proběhnout v časovém limitu"))
                )
            allowed = set(repo.all_files)
            found = _drop_fakes(repo, [m for m in found if m.path in allowed])
            matches.extend(merge_gitleaks(matches, found))
        seen: set[tuple[str, str]] = set()
        findings = []
        for m in matches:
            if (m.fingerprint, m.path) in seen:
                continue
            seen.add((m.fingerprint, m.path))
            findings.append(_to_finding(self, m, history=False))
        # podle přípony a obsahu: textový soubor `x.deb` je obyčejný text, ne balíček
        archives = [rel for rel in repo.all_files if _is_archive(repo, rel)]
        findings.extend(incomplete)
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


def _is_archive(repo: RepoContext, rel: str) -> bool:
    """Archiv nebo balíček podle přípony a obsahu (textový `x.deb` je obyčejný text)."""
    return (
        rel.lower().endswith(ARCHIVE_EXT)
        and not is_build_wrapper(rel, repo.tracked_set)  # jar wrapperu tajemství nemá
        and _binary(repo, rel) is True
    )


def _read_bytes(repo: RepoContext, rel: str, limit: int) -> bytes | None:
    """Obsah binárního souboru do limitu; None pro větší, chybějící nebo symlink."""
    target = repo.path / rel
    try:
        if not target.is_file() or target.is_symlink() or target.stat().st_size > limit:
            return None
        return target.read_bytes()
    except OSError:
        return None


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
        lines = _with_stash_tip(repo, out.splitlines())
    except GitError:
        return set()
    shas: set[str] = set()
    for line in lines:
        stash, *parents = line.split("\0", 1)[0].split()
        shas.update([stash, *parents[1:3]])
    return shas


def _with_stash_tip(repo: RepoContext, lines: list[str]) -> list[str]:
    """Řádky reflogu stashe doplněné o commit, na který `refs/stash` ukazuje.

    Po `git reflog expire` je reflog prázdný, ale stash ref dál ukazuje na poslední stash –
    ten by jinak neprošel nikdo: hlavní průchod `refs/stash` vynechává a nedosažitelný není
    (#266).
    """
    lines = [line for line in lines if line.strip()]
    tip = repo.git.run("rev-parse", "--verify", "-q", "refs/stash^{commit}", check=False).strip()
    if not tip or any(line.split()[0] == tip for line in lines):
        return lines
    parents = repo.git.run("log", "-1", "--format=%P", tip, "--", check=False).strip()
    return [*lines, f"{tip} {parents}\0refs/stash"]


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
        # Oba skenery mají jeden společný limit (#285): gitleaks smí spotřebovat nejvýš
        # polovinu, vestavěný skener (jeho pravidla platí vždy) dostane zbytek, tedy aspoň
        # druhou polovinu a k ní čas, který gitleaks nevyužil.
        deadline = time.monotonic() + timeout
        complete = True
        gitleaks_complete = True
        found: list[SecretMatch] = []
        if gitleaks_available():
            try:
                found = run_gitleaks(repo.path, history=True, timeout=timeout * GITLEAKS_SHARE)
            except subprocess.TimeoutExpired:
                gitleaks_complete = False
            # gitleaks prochází i refs/stash jako obyčejnou historii; stashe projde vestavěný
            # skener sám a označí je zdrojem „stash“ (jinak by nález vypadal jako z větve)
            if found and not repo.hosting_only and (stashes := _stash_commits(repo)):
                found = [m for m in found if m.commit not in stashes]
            found = _drop_fakes(repo, found)
        # vestavěný skener běží vždy – jeho pravidla platí s gitleaksem i bez něj (#266);
        # stash projde zvlášť (i starší položky a změny v pracovním stromu)
        steps: list[Callable[[], Iterator[SecretMatch]]] = [
            lambda: self._log_patch(repo, ("--exclude=refs/stash", "--all"), deadline)
        ]
        if not repo.hosting_only:
            steps.append(lambda: self._stashes(repo, deadline))
            # commity jen v reflogu (amend, reset, zahozená větev) a úplně nedosažitelné
            steps.append(
                lambda: self._log_patch(
                    repo, ("--reflog", "--not", "--all"), deadline, source="unreachable"
                )
            )
            steps.append(lambda: self._unreachable(repo, deadline))
        steps.append(lambda: self._messages(repo, deadline))
        steps.append(lambda: self._tags(repo, deadline))
        results: list[list[SecretMatch]] = []
        for step in steps:
            part: list[SecretMatch] = []
            results.append(part)
            try:
                part.extend(step())  # při vypršení limitu zůstanou dosud nalezené
            except GitTimeout:
                complete = False
                break
            except GitError:
                continue
        builtin = [m for part in results for m in part]
        # nálezy gitleaks z větví hned za historií větví (stejné pořadí jako dřív)
        matches = results[0] + merge_gitleaks(builtin, found) + builtin[len(results[0]) :]
        # Historie větví jde první a od nejnovějšího: poslední výskyt = commit, který tajemství
        # přidal. Nález z větví má přednost před stashem, reflogem, zprávou či tagem.
        by_fp: dict[str, SecretMatch] = {}
        for m in matches:
            first = by_fp.get(m.fingerprint)
            if first is None or (not m.source and not first.source):
                by_fp[m.fingerprint] = m
        findings = [_to_finding(self, m, history=True) for m in by_fp.values()]
        # jedna příčina (časový limit) = jeden nález se stabilním otiskem, ať nestihl
        # gitleaks, vestavěný skener, nebo oba
        if not complete and not gitleaks_complete:
            what = _("historie neprošla celá za {timeout:g} s (gitleaks ani vestavěný skener)")
        elif not complete:
            what = _("historie neprošla celá za {timeout:g} s")
        elif not gitleaks_complete:
            what = _(
                "gitleaks nestihl projít historii za {share:g} s (vestavěný skener ji prošel celou)"
            )
        else:
            return findings
        findings.append(
            self.incomplete(what.format(timeout=timeout, share=timeout * GITLEAKS_SHARE))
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
            # `-m --first-parent`: zahozený stash je merge a bez toho by git diff neukázal
            yield from self._log_patch(
                repo,
                ("-m", "--first-parent", "--no-walk=unsorted", *batch),
                deadline,
                source="unreachable",
            )
            # zprávy commitů, na které už nic neukazuje (#266) – `_messages` je nevidí
            lines = repo.git.stream_lines(
                "log", "--no-walk=unsorted", "--format=%x00commit %H %ct%n%B", *batch,
                timeout=self._remaining(deadline),
            )  # fmt: skip
            yield from _scan_messages(lines)

    def _stashes(self, repo: RepoContext, deadline: float) -> Iterator[SecretMatch]:
        """Všechny stashe: změny v pracovním stromu, index i nesledované soubory (`-u`)."""
        out = repo.git.run(
            "log", "-g", "--format=%H %P%x00%gd", "refs/stash", "--",
            timeout=self._remaining(deadline), check=False,
        )  # fmt: skip
        for line in _with_stash_tip(repo, out.splitlines()):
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
        "kubeconfig.yaml",
        "kubeconfig.yml",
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
    ".kubeconfig.yaml",
    ".kubeconfig.yml",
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


# Ladicí keystore Androidu (#273): Android Gradle plugin ho vygeneruje s veřejně známým heslem
# `android` (alias `androiddebugkey`), takže nic netají. Výjimka jen pro přesný název
# `debug.keystore` vedle `build.gradle(.kts)` modulu nebo ve složce `.android`; keystore
# s jiným názvem nebo jinde je podpisový klíč a zůstává HIGH.
DEBUG_KEYSTORE = "debug.keystore"
GRADLE_BUILD_FILES = ("build.gradle", "build.gradle.kts")


def android_debug_keystore(path: str, tracked: frozenset[str]) -> bool:
    p = PurePosixPath(path)
    if p.name != DEBUG_KEYSTORE:
        return False
    parent = p.parent
    if parent.name == ".android":
        return True
    return any(str(parent / build) in tracked for build in GRADLE_BUILD_FILES)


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


# --- posouzení obsahu .env a *.tfvars (#252) --------------------------------------------
# Soubory, které jsou citlivé jen podle toho, co obsahují. Privátní klíče, stav Terraformu,
# kubeconfig a podobné jsou citlivé vždy a obsah se u nich neposuzuje.
ENV_LIKE = re.compile(r"(?i)^(?:\.env(?:\..+)?|.+\.env|.+\.tfvars)$")
ASSIGNMENT = re.compile(r"^\s*(?:export\s+)?[\"']?([A-Za-z_][A-Za-z0-9_.\-]*)[\"']?\s*[=:]\s*(.*)$")
STRUCTURE = re.compile(r"^[\s{}\[\](),]*$")
INNOCENT_WORDS = frozenset({"true", "false", "yes", "no", "on", "off", "null", "none", "nil"})
SMALL_NUMBER = re.compile(r"[-+]?\d{1,6}(?:\.\d+)?")
# Klíč s tímhle podřetězcem je tajemství i slepený (`DBPASSWORD`, `GITHUBTOKEN`, `MYSQLPWD`).
SECRET_SUBSTRINGS = (
    "password", "passwd", "pwd", "secret", "token", "apikey", "credential", "passphrase",
)  # fmt: skip
# …kromě slov, která podřetězec jen obsahují (`TOKENIZER=whitespace` je nastavení tokenizéru)
NOT_SECRET_SUBSTRINGS = ("tokeniz",)
SHELL_PWD_KEYS = frozenset({"PWD", "OLDPWD"})
# Krátká a víceznačná slova jen jako celé slovo (`BYPASS`, `COMPASS`, `AUTHOR`, `PING`,
# `SPINNER` nejsou tajemství).
SECRET_WORDS = frozenset({"pass", "auth", "salt", "pin"})
# Klíč, jehož hodnota JE heslo (poslední slovo): i malé číslo je pod ním tajemství
# (`DB_PASSWORD=1234`, `PIN=4821`); `PASSWORD_MIN_LENGTH=8` nebo `TOKEN_TTL=3600` ne.
PASSWORD_LAST_WORDS = ("password", "passwd", "pwd", "secret", "token", "passphrase", "apikey")
PASSWORD_WORDS = frozenset({"pass", "pin"})
# `pin` za těmihle slovy je vývod desky, ne PIN (`GPIO_PIN=18`, `LED_PIN=13`)
HARDWARE_PIN_WORDS = frozenset(
    {"gpio", "led", "data", "clock", "clk", "reset", "rst", "cs", "tx", "rx", "sda", "scl",
     "button", "relay", "sensor", "in", "out", "input", "output", "pwm", "irq", "int",
     "enable", "trigger", "echo", "servo", "motor", "buzzer", "dht"}
)  # fmt: skip
# Klíč končící slovem `key` je tajemství (`LICENSE_KEY`, `MAPS_KEY`), kromě datových klíčů.
NOT_SECRET_KEY_WORDS = frozenset(
    {"primary", "foreign", "sort", "partition", "cache", "index", "routing", "shard", "lookup",
     "group", "order", "row", "hash", "dedup", "idempotency", "public", "pub"}
)  # fmt: skip
URL = re.compile(r"(?i)^[a-z][a-z0-9+.\-]*://\S+$")
URL_PARTS = re.compile(r"[/?&=#;:,.]+")
PATH_LIKE = re.compile(r"^(?:~|\.{1,2})?/[\w./\-]*$")
KEY_WORDS = re.compile(r"[A-Z]?[a-z0-9]+|[A-Z]+(?![a-z])")
# Celá hodnota je odkaz na proměnnou nebo příkaz: `$VAR`, `${VAR}`, `${var.x}`, `$(…)`;
# `${VAR:-výchozí}` jen s nevinnou výchozí hodnotou (posuzuje se zvlášť).
VAR_REF = re.compile(r"^(?:\$[A-Za-z_]\w*|\$\{[A-Za-z_][\w.]*\}|\$\(.*\))$")
VAR_DEFAULT = re.compile(r"^\$\{[A-Za-z_]\w*:?[-=](.*)\}$")
# Celá hodnota je zástupná: `<…>`, `{{…}}`, `xxxx`, `****`, `your-…-here`, `changeme`…
# (zástupné slovo jen uvnitř delší hodnoty nestačí: `changeme-<token>` je tajemství)
WHOLE_PLACEHOLDER = re.compile(
    r"(?i)^(?:<[^<>]*>|\{\{[^{}]*\}\}|\[[^\[\]]*\]|x{4,}|\*{4,}|\.{3,}|…"
    r"|(?:your|my)[_-][a-z_-]*|[a-z_-]+[_-]here"
    r"|example|sample|dummy|placeholder|changeme|change[_-]me|redacted|fake|todo|tbd"
    r"|replace[_-]?me|test[_-]?key|secret|password|token|n/a)$"
)


def _key_words(key: str) -> list[str]:
    words = [w.lower() for part in re.split(r"[_.\-]+", key) for w in KEY_WORDS.findall(part)]
    if len(words) > 1 and words[-1] == "pin" and words[-2] in HARDWARE_PIN_WORDS:
        return words[:-1]  # vývod desky: slovo `pin` se jako tajné nepočítá
    return words


def _secret_key(key: str) -> bool:
    """Název proměnné říká, že jde o tajemství (`DB_PASSWORD`, `apiKey`, `GITHUBTOKEN`,
    `LICENSE_KEY`). Jednoznačná slova stačí jako podřetězec, víceznačná musí být celé slovo."""
    if key.upper() in SHELL_PWD_KEYS:
        return False  # pracovní složka shellu (`PWD=/app`), ne heslo; `DB_PWD` heslo je
    flat = re.sub(r"[_.\-]+", "", key.lower())
    for word in NOT_SECRET_SUBSTRINGS:
        flat = flat.replace(word, "")
    if any(word in flat for word in SECRET_SUBSTRINGS):
        return True
    words = _key_words(key)
    if any(w in SECRET_WORDS for w in words):
        return True
    if words and words[-1] == "key":
        return len(words) == 1 or words[-2] not in NOT_SECRET_KEY_WORDS
    return False


def _password_key(key: str) -> bool:
    """Hodnota klíče je sama heslo (rozhoduje poslední slovo, i slepené `DBPASSWORD`)."""
    if key.upper() in SHELL_PWD_KEYS:
        return False
    words = _key_words(key)
    if not words:
        return False
    last = words[-1]
    if last in PASSWORD_WORDS or last.endswith(PASSWORD_LAST_WORDS):
        return True
    return last == "key" and (len(words) == 1 or words[-2] not in NOT_SECRET_KEY_WORDS)


def _url_password_innocent(password: str) -> bool:
    """Heslo z URL je nevinné jen prázdné, výchozí vývojové, celé zástupné nebo odkaz."""
    return (
        not password
        or password.lower() in DEFAULT_DB_PASSWORDS
        or WHOLE_PLACEHOLDER.match(password) is not None
        or VAR_REF.match(password) is not None
    )


def _placeholder(value: str) -> bool:
    """Celá hodnota je zástupná nebo zjevně vymyšlená (ne jen slovo uvnitř delší hodnoty)."""
    return bool(WHOLE_PLACEHOLDER.match(value) or len(set(value)) <= 3 or is_obvious_fake(value))


def _random(value: str) -> bool:
    """Vypadá jako tajemství podle stejné délky a entropie, jakou chce obecné pravidlo."""
    return (
        len(value) >= GENERIC_MIN_LEN
        and entropy(value) >= GENERIC_MIN_ENTROPY
        and not _placeholder(value)
    )


def _unquote(raw: str) -> str:
    """Hodnota bez uvozovek a komentáře za ní (`.env` i HCL)."""
    raw = raw.strip()
    if raw[:1] in ("'", '"'):
        end = raw.find(raw[0], 1)
        return raw[1:end] if end > 0 else raw[1:]
    for marker in (" #", "\t#", " //"):
        raw = raw.split(marker, 1)[0]
    return raw.strip().rstrip(",").strip()


def _innocent(key: str, value: str) -> bool:
    """Prázdná, zástupná, logická nebo malá číselná hodnota či odkaz na proměnnou; pod
    obyčejným klíčem i krátká nebo málo náhodná hodnota (stejná míra jako u obecného pravidla
    skeneru). Pod klíčem typu heslo je nevinné jen tohle a výchozí vývojová hesla."""
    if not value or value.lower() in INNOCENT_WORDS:
        return True
    if SMALL_NUMBER.fullmatch(value):
        return not _password_key(key)  # `PIN=4821` je PIN, `TOKEN_TTL=3600` počet sekund
    if VAR_REF.match(value):
        return True
    if (ref := VAR_DEFAULT.match(value)) is not None:
        return _innocent(key, ref.group(1))
    if _placeholder(value):
        return True
    if URL.match(value):
        # URL posuzuje svoje části, ne název klíče (`AUTH_URL=https://…` není tajemství):
        # tajemství může být uživatel (token bez hesla), heslo i náhodná část cesty či dotazu
        # userinfo je všechno do POSLEDNÍHO `@`, ať obsahuje cokoli (`/`, `@`, `:` v hesle),
        # uživatel a heslo se dělí první dvojtečkou
        userinfo, at, rest = value.split("://", 1)[1].rpartition("@")
        if at:
            user, _sep, password = userinfo.partition(":")
            if not _url_password_innocent(password):
                return False
            if any(_random(part) for part in URL_PARTS.split(user)):
                return False
        return not any(_random(part) for part in URL_PARTS.split(rest))
    if value.lower() in DEFAULT_DB_PASSWORDS:
        return True
    if key and _secret_key(key):
        return False
    if PATH_LIKE.match(value):  # cesta: náhodná smí být jen některá její část
        return not any(_random(part) for part in URL_PARTS.split(value))
    return " " in value or not _random(value)


def env_values(text: str) -> Iterator[tuple[str, str]]:
    """Dvojice (klíč, hodnota) z `.env` nebo `*.tfvars`; řádek mimo přiřazení má klíč ""."""
    for line in text.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith(("#", "//", "/*", "*")) or STRUCTURE.match(line):
            continue
        if (m := ASSIGNMENT.match(line)) is not None:
            key, raw = m.group(1), m.group(2).strip()
            if raw in ("{", "[") or raw.startswith("<<"):
                continue  # mapa, seznam nebo heredoc: položky přijdou na dalších řádcích
            yield key, _unquote(raw)
        else:
            yield "", _unquote(stripped)


def env_content(repo: RepoContext, path: str) -> tuple[Severity, Confidence] | None:
    """Posouzení obsahu `.env`/`*.tfvars` (#252); None = posuzuje se jen podle názvu.

    Skener tajemství v souboru něco najde → HIGH s jistotou jako u secrets-tree; hodnota pod klíčem typu heslo nebo
    dlouhá náhodná hodnota → HIGH pravděpodobný; jinak (jen zástupné, prázdné, logické či
    malé číselné hodnoty) LOW odhad. Soubor nad limit velikosti nebo binární zůstává HIGH."""
    if not ENV_LIKE.match(PurePosixPath(path).name):
        return None
    text = repo.read_text(path)
    if text is None:
        return None
    if hits := scan_text(text, path):
        # stejná jistota jako u nálezu secrets-tree (v testech a příkladech nižší)
        best = max((match_confidence(m.rule, path) for m in hits), key=lambda c: c.rank)
        return Severity.HIGH, best
    if any(not _innocent(key, value) for key, value in env_values(text)):
        return Severity.HIGH, Confidence.LIKELY
    return Severity.LOW, Confidence.GUESS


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
            confidence = Confidence.CERTAIN
            severity: Severity | None = None  # None = výchozí závažnost kontroly (HIGH)
            if android_debug_keystore(path, repo.tracked_set):
                severity, confidence = Severity.LOW, Confidence.LIKELY
                msg = _(
                    "{path} je v gitu – ladicí keystore Androidu má veřejně známé heslo „android“, sám nic netají; nepodepisuj jím vydání a skutečný podpisový klíč do gitu nedávej"
                )
            elif is_sensitive_file(path) or _content_sensitive(repo, path):
                severity = Severity.MEDIUM if name in HISTORY_NAMES else None
                msg = _("{path} je v gitu – soubor s tajemstvími nemá být verzovaný")
                if (judged := env_content(repo, path)) is not None:
                    severity, confidence = judged
                    if confidence is Confidence.GUESS:
                        msg = _(
                            "{path} je v gitu – zatím jen se zástupnými nebo nevinnými hodnotami, skutečné tajemství do něj nepatří"
                        )
            elif (dump := _dump_severity(repo, path)) is not None:
                severity = dump
                msg = _("{path} je v gitu – databáze nebo dump často obsahuje osobní údaje a hesla")
            else:
                continue
            findings.append(
                self.finding(
                    msg.format(path=path),
                    severity=severity,
                    path=path,
                    key=path,
                    confidence=confidence,
                )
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
            # odhad (#252) posuzuje jen současný obsah, dřívější verze souboru mohla mít
            # skutečná tajemství – výzva k rotaci proto zůstává, jen podmíněná
            notes=[
                _(
                    "Tajemství z těchto souborů zůstávají v historii – považuj je za prozrazená a rotuj je."
                )
                if any(f.confidence is not Confidence.GUESS for f in findings)
                else _(
                    "Současný obsah vypadá neškodně, ale pokud soubor někdy obsahoval skutečné hodnoty, zůstávají v historii – rotuj je. V historii je hledá kontrola secrets-history."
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
            # jistější nález jiné kontroly se do odhadu neschová (#252)
            and f.confidence.rank <= t.confidence.rank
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
