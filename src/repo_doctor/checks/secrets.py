"""Tajemství v aktuálních souborech a v historii, commitnuté citlivé soubory."""

from __future__ import annotations

import re
import subprocess
from datetime import UTC, datetime
from pathlib import PurePosixPath

from repo_doctor.checks.base import Check, RepoContext, register
from repo_doctor.gitwrap import GitError, GitTimeout
from repo_doctor.i18n import N_, _
from repo_doctor.models import Category, FileChange, Finding, Patch, Severity
from repo_doctor.secrets_scan import (
    SecretMatch,
    gitleaks_available,
    parse_log_patch,
    run_gitleaks,
    scan_text,
)


def _to_finding(check: Check, m: SecretMatch, *, history: bool) -> Finding:
    when = datetime.fromtimestamp(m.commit_ts, UTC) if m.commit_ts else None
    if history and m.commit:
        msg = _("{kind} v commitu {commit} · {path}").format(
            kind=m.kind, commit=m.commit[:7], path=m.path
        )
    else:
        msg = _("{kind} v souboru {path}").format(kind=m.kind, path=m.path)
    return check.finding(
        msg,
        path=m.path,
        line=m.line or None,
        commit=m.commit if history else None,
        commit_date=when,
        snippet=m.masked,
        kind=m.kind,
        key=f"{m.rule}:{m.fingerprint}",
        rule=m.rule,
    )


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
        if gitleaks_available():
            try:
                matches = run_gitleaks(
                    repo.path, history=False, timeout=repo.config.limits.history_timeout_s
                )
            except subprocess.TimeoutExpired:
                return [self.incomplete(_("gitleaks nestihl proběhnout v časovém limitu"))]
            allowed = set(repo.all_files)
            matches = _drop_fakes(repo, [m for m in matches if m.path in allowed])
        else:
            matches = []
            for rel in repo.all_files:
                text = repo.read_text(rel)
                if text:
                    matches.extend(scan_text(text, rel))
        seen: set[tuple[str, str]] = set()
        findings = []
        for m in matches:
            if (m.fingerprint, m.path) in seen:
                continue
            seen.add((m.fingerprint, m.path))
            findings.append(_to_finding(self, m, history=False))
        return findings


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
        complete = True
        if gitleaks_available():
            try:
                matches = run_gitleaks(repo.path, history=True, timeout=timeout)
            except subprocess.TimeoutExpired:
                return [self.incomplete(_("gitleaks nestihl projít historii v časovém limitu"))]
            matches = _drop_fakes(repo, matches)
        else:
            matches = []
            try:
                lines = repo.git.stream_lines(
                    "log",
                    "--all",
                    "-p",
                    "-U0",
                    "--no-color",
                    "--no-textconv",
                    "--no-ext-diff",
                    "--no-renames",
                    "--format=%x00commit %H %ct",
                    timeout=timeout,
                )
                matches.extend(parse_log_patch(lines))
            except GitTimeout:
                complete = False
            except GitError:
                return []
        # log jde od nejnovějšího: poslední výskyt = commit, který tajemství přidal
        by_fp: dict[str, SecretMatch] = {}
        for m in matches:
            by_fp[m.fingerprint] = m
        findings = [_to_finding(self, m, history=True) for m in by_fp.values()]
        if not complete:
            findings.append(
                self.incomplete(
                    _("historie neprošla celá za {timeout:g} s").format(timeout=timeout)
                )
            )
        return findings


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
        return Patch(
            check_id=self.id,
            title=_("Přestat verzovat citlivé soubory"),
            summary="git rm --cached " + " ".join(paths) + _(" (soubory na disku zůstanou)"),
            changes=changes,
            notes=[
                _(
                    "Tajemství z těchto souborů zůstávají v historii – považuj je za prozrazená a rotuj je."
                ),
            ],
        )
