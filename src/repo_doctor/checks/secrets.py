"""Secrets in current files and in history, committed sensitive files."""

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
from repo_doctor.gitwrap import GitError, GitTimeout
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
from repo_doctor.words import plural

# shared `git log -p` options for the history scan (no filters or external diff from the repo config)
LOG_PATCH_ARGS = (
    "-p",
    "-U0",
    "--no-color",
    "--no-textconv",
    "--no-ext-diff",
    "--no-renames",
    "--format=%x00commit %H %ct",
)
# Archives and packages: the scanner does not unpack them, it only warns that it did not check them.
ARCHIVE_EXT = (
    ".zip", ".tar", ".tgz", ".gz", ".bz2", ".xz", ".zst", ".7z", ".rar",
    ".jar", ".war", ".ear", ".apk", ".aab", ".ipa", ".whl", ".egg", ".nupkg", ".deb", ".rpm",
)  # fmt: skip
# Images, audio, video, fonts and PDFs over the size limit: printable chunks in them carry no
# secrets (the data is compressed), so the incomplete-scan report does not list them.
MEDIA_EXT = (
    ".png", ".jpg", ".jpeg", ".gif", ".webp", ".bmp", ".ico", ".icns", ".tif", ".tiff", ".avif",
    ".heic", ".psd", ".mp3", ".mp4", ".m4a", ".wav", ".ogg", ".flac", ".webm", ".mov", ".avi",
    ".mkv", ".woff", ".woff2", ".ttf", ".otf", ".eot", ".pdf",
)  # fmt: skip
# Notebooks and HAR files tend to be larger because of images and responses; they are read up to a multiple of `max_file_kb`.
STRUCTURED_LIMIT_FACTOR = 16
UNSCANNED_SHOWN = 5
# share of the `history_timeout_s` limit that gitleaks may use in history (#285)
GITLEAKS_SHARE = 0.5


def _to_finding(check: Check, m: SecretMatch, *, history: bool) -> Finding:
    when = datetime.fromtimestamp(m.commit_ts, UTC) if m.commit_ts else None
    if m.source == "message" and m.commit:
        msg = f"{m.kind} in the message of commit {m.commit[:7]}"
    elif m.source == "tag":
        msg = "{kind} in the annotation of tag {tag}".format(kind=m.kind, tag=m.ref or "?")
    elif m.source == "stash":
        msg = "{kind} in stash {stash} · {path}".format(
            kind=m.kind, stash=m.ref or "stash", path=m.path
        )
    elif m.source == "unreachable" and m.commit:
        msg = f"{m.kind} in commit {m.commit[:7]} outside branches · {m.path}"
    elif history and m.commit:
        msg = f"{m.kind} in commit {m.commit[:7]} · {m.path}"
    else:
        msg = f"{m.kind} in file {m.path}"
    if is_example_path(m.path):
        # #252: a guide, example or test usually holds a sample – lower confidence, the finding stays
        msg += " (looks like an example)"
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
        # a generic rule in a sample (a guess) must not stay HIGH – in the band it would count as MED
        # and look like a leak in the list; a provider format stays HIGH even in a guide (#285)
        severity=Severity.LOW if confidence is Confidence.GUESS else None,
        confidence=confidence,
        rule=m.rule,
    )
    if m.source:
        finding.data["source"] = m.source
    return finding


def _drop_fakes(repo: RepoContext, matches: list[SecretMatch]) -> list[SecretMatch]:
    """Drops obviously made-up values from gitleaks; remembers their fingerprints for the report."""
    if not repo.config.hide_fake_secrets:
        return matches
    repo.hidden_fakes.update(m.fingerprint for m in matches if m.fake)
    return [m for m in matches if not m.fake]


@register
class SecretsTree(Check):
    id = "secrets-tree"
    title = "Secrets in current files"
    severity = Severity.HIGH
    category = Category.SECURITY

    def run(self, repo: RepoContext) -> list[Finding]:
        too_large: list[str] = []
        # the built-in scanner always runs – its rules apply with or without gitleaks (#266)
        matches: list[SecretMatch] = []
        for rel in repo.all_files:
            if is_skipped_path(rel):
                continue
            text = self._read(repo, rel)
            if text:
                matches.extend(scan_text(text, rel))
                continue
            if text is not None:
                continue  # empty file
            binary = _binary(repo, rel)
            if binary is False:
                too_large.append(rel)  # text file skipped because of its size
            elif binary and not _is_archive(repo, rel):
                # a binary outside archives: printable chunks like `strings` (#266)
                data = _read_bytes(repo, rel, repo.config.limits.max_file_kb * 1024)
                if data is not None:
                    matches.extend(scan_binary(data, rel))
                elif not rel.lower().endswith(MEDIA_EXT):
                    too_large.append(rel)
        incomplete: list[Finding] = []
        if gitleaks_available():
            # gitleaks has its limit in whole MB; it skips larger files and they are reported the same way
            # as with the built-in scanner
            max_mb = max(1, math.ceil(repo.config.limits.max_file_kb / 1024))
            try:
                found = run_gitleaks(
                    repo.path,
                    history=False,
                    timeout=repo.config.limits.history_timeout_s,
                    max_mb=max_mb,
                    # only files the built-in scanner goes through – not ignored folders (#285)
                    files=repo.all_files,
                )
            except subprocess.TimeoutExpired:
                found = []
                incomplete.append(self.incomplete("gitleaks did not finish within the time limit"))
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
        # by extension and content: a text file `x.deb` is plain text, not a package
        archives = [rel for rel in repo.all_files if _is_archive(repo, rel)]
        findings.extend(incomplete)
        if archives:
            findings.append(
                self.incomplete(
                    f"archives and packages are not scanned ({len(archives)}): {_shown(archives)}",
                    part="archives",
                )
            )
        if too_large:
            findings.append(
                self.incomplete(
                    f"files over the {repo.config.limits.max_file_kb} kB limit were not scanned ({len(too_large)}): {_shown(too_large)}",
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
    """Archive or package by extension and content (a text `x.deb` is plain text)."""
    return (
        rel.lower().endswith(ARCHIVE_EXT)
        and not is_build_wrapper(rel, repo.tracked_set)  # a wrapper jar holds no secrets
        and _binary(repo, rel) is True
    )


def _read_bytes(repo: RepoContext, rel: str, limit: int) -> bytes | None:
    """Content of a binary file up to the limit; None for larger, missing or symlink."""
    target = repo.path / rel
    try:
        if not target.is_file() or target.is_symlink() or target.stat().st_size > limit:
            return None
        return target.read_bytes()
    except OSError:
        return None


def _binary(repo: RepoContext, rel: str) -> bool | None:
    """Binary content (NUL in the first 8 KiB); None for a missing file or symlink."""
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
    """Commits of all stashes including the index and untracked files (2nd and 3rd parent)."""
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
    """Stash reflog lines extended with the commit `refs/stash` points to.

    After `git reflog expire` the reflog is empty, but the stash ref still points to the last stash –
    nothing else would check it: the main pass skips `refs/stash` and it is not unreachable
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
        shown += " " + plural(rest, "and {n} more", "and {n} more").format(n=rest)
    return shown


@register
class SecretsHistory(Check):
    id = "secrets-history"
    title = "Secrets in commit history"
    severity = Severity.HIGH
    category = Category.SECURITY

    def run(self, repo: RepoContext) -> list[Finding]:
        if repo.head is None and not repo.git.branches():
            return []
        timeout = repo.config.limits.history_timeout_s
        # Both scanners share one limit (#285): gitleaks may use at most
        # half, the built-in scanner (its rules always apply) gets the rest, i.e. at least
        # the other half plus the time gitleaks did not use.
        deadline = time.monotonic() + timeout
        complete = True
        gitleaks_complete = True
        found: list[SecretMatch] = []
        if gitleaks_available():
            try:
                found = run_gitleaks(repo.path, history=True, timeout=timeout * GITLEAKS_SHARE)
            except subprocess.TimeoutExpired:
                gitleaks_complete = False
            # gitleaks also walks refs/stash as ordinary history; the built-in scanner goes through stashes
            # itself and marks them with the source "stash" (otherwise the finding would look like it came from a branch)
            if found and not repo.hosting_only and (stashes := _stash_commits(repo)):
                found = [m for m in found if m.commit not in stashes]
            found = _drop_fakes(repo, found)
        # the built-in scanner always runs – its rules apply with or without gitleaks (#266);
        # stashes are scanned separately (including older entries and working tree changes)
        steps: list[Callable[[], Iterator[SecretMatch]]] = [
            lambda: self._log_patch(repo, ("--exclude=refs/stash", "--all"), deadline)
        ]
        if not repo.hosting_only:
            steps.append(lambda: self._stashes(repo, deadline))
            # commits only in the reflog (amend, reset, discarded branch) and completely unreachable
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
                part.extend(step())  # when the limit runs out, what was found so far stays
            except GitTimeout:
                complete = False
                break
            except GitError:
                continue
        builtin = [m for part in results for m in part]
        # gitleaks findings from branches right after the branch history (same order as before)
        matches = results[0] + merge_gitleaks(builtin, found) + builtin[len(results[0]) :]
        # Branch history goes first and from the newest: the last occurrence = the commit that added
        # the secret. A finding from branches takes precedence over stash, reflog, message or tag.
        by_fp: dict[str, SecretMatch] = {}
        for m in matches:
            first = by_fp.get(m.fingerprint)
            if first is None or (not m.source and not first.source):
                by_fp[m.fingerprint] = m
        findings = [_to_finding(self, m, history=True) for m in by_fp.values()]
        # one cause (time limit) = one finding with a stable fingerprint, whether gitleaks,
        # the built-in scanner or both ran out of time
        if not complete and not gitleaks_complete:
            what = "the history was not fully scanned within {timeout:g} s (neither gitleaks nor the built-in scanner)"
        elif not complete:
            what = "the history was not fully scanned within {timeout:g} s"
        elif not gitleaks_complete:
            what = "gitleaks did not get through the history in {share:g} s (the built-in scanner scanned all of it)"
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
        """Commits that no branch, tag or reflog points to (git fsck, read-only)."""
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
            # `-m --first-parent`: a dropped stash is a merge and without it git diff would show nothing
            yield from self._log_patch(
                repo,
                ("-m", "--first-parent", "--no-walk=unsorted", *batch),
                deadline,
                source="unreachable",
            )
            # messages of commits nothing points to any more (#266) – `_messages` does not see them
            lines = repo.git.stream_lines(
                "log", "--no-walk=unsorted", "--format=%x00commit %H %ct%n%B", *batch,
                timeout=self._remaining(deadline),
            )  # fmt: skip
            yield from _scan_messages(lines)

    def _stashes(self, repo: RepoContext, deadline: float) -> Iterator[SecretMatch]:
        """All stashes: working tree changes, the index and untracked files (`-u`)."""
        out = repo.git.run(
            "log", "-g", "--format=%H %P%x00%gd", "refs/stash", "--",
            timeout=self._remaining(deadline), check=False,
        )  # fmt: skip
        for line in _with_stash_tip(repo, out.splitlines()):
            shas, _sep, ref = line.partition("\0")
            stash, *parents = shas.split()
            # a stash is a merge: against the 1st parent = working tree; 2nd parent = index, 3rd = untracked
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
        """Annotated tag texts (lightweight tags only have the commit message, which was already checked)."""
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
    """Commit messages from `git log --format=%x00commit %H %ct%n%B`."""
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
        "credentials",  # also .aws/credentials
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
# files that go into .gitignore by a generic pattern (not just by the path of the found file)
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
# public parts: cert.pem, ca.pem, fullchain.pem, server-cert.pem, ca_bundle.pem… (whole words)
SAFE_PUBLIC = re.compile(
    r"(?i)(?:^|[._-])(public|pub|cert|crt|chain|fullchain|ca|bundle)(?:[._-]|$)"
)
# .npmrc with a token: `_authToken=…` / `_auth=…`, except a reference to the environment variable `${NPM_TOKEN}`
NPMRC_AUTH = re.compile(r"(?m)^\s*(?:\S*:)?_(?:authToken|auth|password)\s*=\s*(?!\$\{)\S")
DOCKER_AUTH = re.compile(r'"(?:auth|identitytoken)"\s*:\s*"[^"$]+')
WIREGUARD_KEY = re.compile(r"(?mi)^\s*PrivateKey\s*=\s*\S")
# databases and dumps: extension → (size threshold in bytes, severity)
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
    """Sensitive file by its name alone (without reading the content)."""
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


# Android debug keystore (#273): the Android Gradle plugin generates it with the publicly known password
# `android` (alias `androiddebugkey`), so it hides nothing. The exception applies only to the exact name
# `debug.keystore` next to a `build.gradle(.kts)` module or in the `.android` folder; a keystore
# with another name or elsewhere is a signing key and stays HIGH.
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
    """Files that are sensitive only with credentials inside (.npmrc, Docker, WireGuard)."""
    p = PurePosixPath(path)
    lowered = p.name.lower()
    if _safe_name(lowered):
        return False
    if lowered == ".npmrc":
        pattern = NPMRC_AUTH
    elif lowered == "config.json" and p.parent.name.lower() == ".docker":
        pattern = DOCKER_AUTH
    elif lowered.endswith(".conf"):  # WireGuard: wg0.conf etc.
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
    """Dump or database over the size threshold (small files tend to be a schema or an empty DB)."""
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


# --- assessing the content of .env and *.tfvars (#252) -----------------------------------
# Files that are sensitive only depending on what they contain. Private keys, Terraform state,
# kubeconfig and the like are always sensitive and their content is not assessed.
ENV_LIKE = re.compile(r"(?i)^(?:\.env(?:\..+)?|.+\.env|.+\.tfvars)$")
ASSIGNMENT = re.compile(r"^\s*(?:export\s+)?[\"']?([A-Za-z_][A-Za-z0-9_.\-]*)[\"']?\s*[=:]\s*(.*)$")
STRUCTURE = re.compile(r"^[\s{}\[\](),]*$")
INNOCENT_WORDS = frozenset({"true", "false", "yes", "no", "on", "off", "null", "none", "nil"})
SMALL_NUMBER = re.compile(r"[-+]?\d{1,6}(?:\.\d+)?")
# A key with this substring is a secret even when glued together (`DBPASSWORD`, `GITHUBTOKEN`, `MYSQLPWD`).
SECRET_SUBSTRINGS = (
    "password", "passwd", "pwd", "secret", "token", "apikey", "credential", "passphrase",
)  # fmt: skip
# …except words that merely contain the substring (`TOKENIZER=whitespace` is a tokenizer setting)
NOT_SECRET_SUBSTRINGS = ("tokeniz",)
SHELL_PWD_KEYS = frozenset({"PWD", "OLDPWD"})
# Short and ambiguous words only as a whole word (`BYPASS`, `COMPASS`, `AUTHOR`, `PING`,
# `SPINNER` are not secrets).
SECRET_WORDS = frozenset({"pass", "auth", "salt", "pin"})
# A key whose value IS a password (last word): even a small number under it is a secret
# (`DB_PASSWORD=1234`, `PIN=4821`); `PASSWORD_MIN_LENGTH=8` or `TOKEN_TTL=3600` are not.
PASSWORD_LAST_WORDS = ("password", "passwd", "pwd", "secret", "token", "passphrase", "apikey")
PASSWORD_WORDS = frozenset({"pass", "pin"})
# `pin` after these words is a board pin, not a PIN (`GPIO_PIN=18`, `LED_PIN=13`)
HARDWARE_PIN_WORDS = frozenset(
    {"gpio", "led", "data", "clock", "clk", "reset", "rst", "cs", "tx", "rx", "sda", "scl",
     "button", "relay", "sensor", "in", "out", "input", "output", "pwm", "irq", "int",
     "enable", "trigger", "echo", "servo", "motor", "buzzer", "dht"}
)  # fmt: skip
# A key ending with the word `key` is a secret (`LICENSE_KEY`, `MAPS_KEY`), except data keys.
NOT_SECRET_KEY_WORDS = frozenset(
    {"primary", "foreign", "sort", "partition", "cache", "index", "routing", "shard", "lookup",
     "group", "order", "row", "hash", "dedup", "idempotency", "public", "pub"}
)  # fmt: skip
URL = re.compile(r"(?i)^[a-z][a-z0-9+.\-]*://\S+$")
URL_PARTS = re.compile(r"[/?&=#;:,.]+")
PATH_LIKE = re.compile(r"^(?:~|\.{1,2})?/[\w./\-]*$")
KEY_WORDS = re.compile(r"[A-Z]?[a-z0-9]+|[A-Z]+(?![a-z])")
# The whole value is a reference to a variable or command: `$VAR`, `${VAR}`, `${var.x}`, `$(…)`;
# `${VAR:-default}` only with an innocent default value (assessed separately).
VAR_REF = re.compile(r"^(?:\$[A-Za-z_]\w*|\$\{[A-Za-z_][\w.]*\}|\$\(.*\))$")
VAR_DEFAULT = re.compile(r"^\$\{[A-Za-z_]\w*:?[-=](.*)\}$")
# The whole value is a placeholder: `<…>`, `{{…}}`, `xxxx`, `****`, `your-…-here`, `changeme`…
# (a placeholder word only inside a longer value is not enough: `changeme-<token>` is a secret)
WHOLE_PLACEHOLDER = re.compile(
    r"(?i)^(?:<[^<>]*>|\{\{[^{}]*\}\}|\[[^\[\]]*\]|x{4,}|\*{4,}|\.{3,}|…"
    r"|(?:your|my)[_-][a-z_-]*|[a-z_-]+[_-]here"
    r"|example|sample|dummy|placeholder|changeme|change[_-]me|redacted|fake|todo|tbd"
    r"|replace[_-]?me|test[_-]?key|secret|password|token|n/a)$"
)


def _key_words(key: str) -> list[str]:
    words = [w.lower() for part in re.split(r"[_.\-]+", key) for w in KEY_WORDS.findall(part)]
    if len(words) > 1 and words[-1] == "pin" and words[-2] in HARDWARE_PIN_WORDS:
        return words[:-1]  # board pin: the word `pin` does not count as secret
    return words


def _secret_key(key: str) -> bool:
    """The variable name says it is a secret (`DB_PASSWORD`, `apiKey`, `GITHUBTOKEN`,
    `LICENSE_KEY`). Unambiguous words are enough as a substring, ambiguous ones must be a whole word."""
    if key.upper() in SHELL_PWD_KEYS:
        return False  # the shell working directory (`PWD=/app`), not a password; `DB_PWD` is a password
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
    """The key's value is itself a password (the last word decides, even glued `DBPASSWORD`)."""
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
    """A password from a URL is innocent only when empty, a default dev one, a full placeholder or a reference."""
    return (
        not password
        or password.lower() in DEFAULT_DB_PASSWORDS
        or WHOLE_PLACEHOLDER.match(password) is not None
        or VAR_REF.match(password) is not None
    )


def _placeholder(value: str) -> bool:
    """The whole value is a placeholder or obviously made up (not just a word inside a longer value)."""
    return bool(WHOLE_PLACEHOLDER.match(value) or len(set(value)) <= 3 or is_obvious_fake(value))


def _random(value: str) -> bool:
    """Looks like a secret by the same length and entropy the generic rule requires."""
    return (
        len(value) >= GENERIC_MIN_LEN
        and entropy(value) >= GENERIC_MIN_ENTROPY
        and not _placeholder(value)
    )


def _unquote(raw: str) -> str:
    """Value without quotes and the comment after it (`.env` and HCL)."""
    raw = raw.strip()
    if raw[:1] in ("'", '"'):
        end = raw.find(raw[0], 1)
        return raw[1:end] if end > 0 else raw[1:]
    for marker in (" #", "\t#", " //"):
        raw = raw.split(marker, 1)[0]
    return raw.strip().rstrip(",").strip()


def _innocent(key: str, value: str) -> bool:
    """An empty, placeholder, boolean or small numeric value or a variable reference; under
    an ordinary key also a short or barely random value (the same measure as the scanner's generic
    rule). Under a password-type key only this and default dev passwords are innocent."""
    if not value or value.lower() in INNOCENT_WORDS:
        return True
    if SMALL_NUMBER.fullmatch(value):
        return not _password_key(key)  # `PIN=4821` is a PIN, `TOKEN_TTL=3600` a number of seconds
    if VAR_REF.match(value):
        return True
    if (ref := VAR_DEFAULT.match(value)) is not None:
        return _innocent(key, ref.group(1))
    if _placeholder(value):
        return True
    if URL.match(value):
        # A URL is judged by its parts, not by the key name (`AUTH_URL=https://…` is not a secret):
        # the secret may be the user (a token without a password), the password or a random part of the path or query.
        # userinfo is everything up to the LAST `@`, whatever it contains (`/`, `@`, `:` in the password),
        # user and password are split at the first colon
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
    if PATH_LIKE.match(value):  # a path: only some of its parts may be random
        return not any(_random(part) for part in URL_PARTS.split(value))
    return " " in value or not _random(value)


def env_values(text: str) -> Iterator[tuple[str, str]]:
    """(key, value) pairs from `.env` or `*.tfvars`; a line outside an assignment has the key ""."""
    for line in text.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith(("#", "//", "/*", "*")) or STRUCTURE.match(line):
            continue
        if (m := ASSIGNMENT.match(line)) is not None:
            key, raw = m.group(1), m.group(2).strip()
            if raw in ("{", "[") or raw.startswith("<<"):
                continue  # a map, list or heredoc: the items come on the next lines
            yield key, _unquote(raw)
        else:
            yield "", _unquote(stripped)


def env_content(repo: RepoContext, path: str) -> tuple[Severity, Confidence] | None:
    """Assessment of `.env`/`*.tfvars` content (#252); None = judged by the name only.

    The secret scanner finds something in the file → HIGH with the same confidence as secrets-tree; a value under a password-type key or
    a long random value → HIGH likely; otherwise (only placeholder, empty, boolean or
    small numeric values) a LOW guess. A file over the size limit or a binary one stays HIGH."""
    if not ENV_LIKE.match(PurePosixPath(path).name):
        return None
    text = repo.read_text(path)
    if text is None:
        return None
    if hits := scan_text(text, path):
        # the same confidence as a secrets-tree finding (lower in tests and examples)
        best = max((match_confidence(m.rule, path) for m in hits), key=lambda c: c.rank)
        return Severity.HIGH, best
    if any(not _innocent(key, value) for key, value in env_values(text)):
        return Severity.HIGH, Confidence.LIKELY
    return Severity.LOW, Confidence.GUESS


def ignore_entry(path: str) -> str:
    """A .gitignore line: a generic pattern for unambiguous file types, otherwise the path to the file."""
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
    title = "Committed sensitive file"
    severity = Severity.HIGH
    category = Category.SECURITY
    fixable = True

    def run(self, repo: RepoContext) -> list[Finding]:
        findings: list[Finding] = []
        for path in repo.tracked_files:
            name = PurePosixPath(path).name.lower()
            confidence = Confidence.CERTAIN
            severity: Severity | None = None  # None = the check's default severity (HIGH)
            if android_debug_keystore(path, repo.tracked_set):
                severity, confidence = Severity.LOW, Confidence.LIKELY
                msg = "{path} is in git – the Android debug keystore has the publicly known password “android” and hides nothing by itself; do not sign releases with it and do not put a real signing key into git"
            elif is_sensitive_file(path) or _content_sensitive(repo, path):
                severity = Severity.MEDIUM if name in HISTORY_NAMES else None
                msg = "{path} is in git – a file with secrets should not be versioned"
                if (judged := env_content(repo, path)) is not None:
                    severity, confidence = judged
                    if confidence is Confidence.GUESS:
                        msg = "{path} is in git – so far only with placeholder or innocent values, a real secret does not belong there"
            elif (dump := _dump_severity(repo, path)) is not None:
                severity = dump
                msg = "{path} is in git – a database or dump often contains personal data and passwords"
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
                header=f"# repo-doctor: sensitive files ({repo.now:%Y-%m-%d})",
                old=repo.read_text(".gitignore"),
            )
        ]
        changes += [FileChange(path=p, action="untrack", old=None) for p in paths]
        head = (repo.git.rev_parse("HEAD") or "HEAD")[:12]
        # git deletes the file from disk on a merge or checkout of a branch that stops tracking it –
        # a local merge and repo-doctor's Sync restore it, otherwise we say so (#198)
        restore = "Merging the fix branch makes git delete the files from disk. Local merge and Sync in repo-doctor restore them automatically; after git pull, merge or checkout elsewhere restore them with: {cmds}".format(
            cmds="; ".join(
                f"git show {shlex.quote(head + ':' + p)} > {shlex.quote(p)}" for p in paths
            )
        )
        return Patch(
            check_id=self.id,
            title="Stop versioning sensitive files",
            summary="git rm --cached "
            + " ".join(paths)
            + " (removed from git, the files stay in the working tree)",
            details=restore,
            changes=changes,
            # the guess (#252) only judges the current content, an earlier version of the file may have had
            # real secrets – so the rotation prompt stays, only conditional
            notes=[
                "The secrets in these files stay in history – treat them as leaked and rotate them."
                if any(f.confidence is not Confidence.GUESS for f in findings)
                else "The current content looks harmless, but if the file ever held real values, they stay in history – rotate them. The secrets-history check looks for them there.",
                restore,
            ],
        )


def _fp(f: Finding) -> str | None:
    """Secret fingerprint from the `rule:fingerprint` key (secrets-tree and secrets-history findings)."""
    key = f.key or ""
    return key.split(":", 1)[1] if ":" in key else None


# findings of other checks that describe the secret itself on the line (not another problem of the same
# line like `curl -k` or `chmod 777`) – only those can be merged with a secrets-tree finding
_SECRET_KEY_PARTS = {
    "docker-hygiene": (":ENV:", ":ARG:"),
    "iac-risks": (":var-secret:", ":plain-secret:"),
    "python-risks": (":secret-key:",),
}


def _same_secret(f: Finding) -> bool:
    parts = _SECRET_KEY_PARTS.get(f.check_id, ())
    return any(p in (f.key or "") for p in parts)


def merge_duplicates(findings: list[Finding]) -> list[Finding]:
    """One secret = one finding (#195). Called after the allowlist, so the keys and fingerprints
    of findings stay the same and allowlist entries remain valid.

    - `secrets-history` with the same fingerprint as `secrets-tree` is not reported separately; the finding in
      the tree gets `in_history_since` (the commit that added the secret).
    - Another security check on the same line as `secrets-tree` (e.g. `ENV` with a password
      in a Dockerfile for `docker-hygiene`) is merged into the finding in the tree (`also_reported_by`),
      so it counts once in the total and the score.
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
            # a more certain finding of another check does not get hidden in a guess (#252)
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
