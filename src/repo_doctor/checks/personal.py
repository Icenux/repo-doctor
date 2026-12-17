"""Vlastní osobní údaje v souborech, historii a metadatech (`personal-data`)."""

from __future__ import annotations

import re
from collections.abc import Callable, Iterable, Iterator
from pathlib import Path, PurePosixPath

from repo_doctor import filemeta
from repo_doctor.checks.base import Check, RepoContext, register
from repo_doctor.gitwrap import GitError, GitTimeout
from repo_doctor.i18n import N_, _
from repo_doctor.masking import mask_term
from repo_doctor.models import Category, Finding, Severity

MAX_FINDINGS = 50
MIN_TERM = 3
HOME_ROOTS = ("/home/", "/Users/")
OWN_HOME_ID = "home"  # id vlastní domovské složky v klíči nálezu historie
METADATA_EXT = filemeta.IMAGE_EXT | filemeta.PDF_EXT | filemeta.OFFICE_EXT
# Jména z ukázek, návodů a CI – neprozrazují nikoho konkrétního.
PLACEHOLDER_USERS = frozenset(
    {
        "user",
        "users",
        "username",
        "youruser",
        "yourname",
        "your-name",
        "your_name",
        "you",
        "me",
        "name",
        "example",
        "foo",
        "bar",
        "baz",
        "qux",
        "quux",
        "foobar",
        "foobaz",
        "hello",
        "world",
        "someone",
        "somebody",
        "myuser",
        "myname",
        "yourusername",
        "your-username",
        "your_username",
        "testuser",
        "demo",
        "sample",
        "xxx",
        "johndoe",
        "janedoe",
        "jane",
        "john",
        "jdoe",
        "alice",
        "bob",
        "runner",
        "ubuntu",
        "debian",
        "vagrant",
        "ec2-user",
        "pi",
        "admin",
        "root",
        "guest",
        "nobody",
        "shared",
        "public",
        "default",
        "linuxbrew",
        "git",
        "app",
        "node",
        "circleci",
        "travis",
        "jenkins",
        "docker",
        "build",
        "builder",
        "dev",
        "developer",
        "test",
        "tester",
    }
)
# číslované varianty vzorových jmen (`user1`, `test2`, `foo3`)
_NUMBERED_PLACEHOLDER = re.compile(r"(?:user|test|demo|foo|bar)\d{1,3}", re.IGNORECASE)


def is_placeholder_user(name: str) -> bool:
    """Jméno z ukázek a testů (domovská složka `user`, `foobar`), ne skutečný účet."""
    return name.casefold() in PLACEHOLDER_USERS or bool(_NUMBERED_PLACEHOLDER.fullmatch(name))


HOME_PATH = re.compile(
    r"(?<![\w.-])(?:/home|/Users|[A-Za-z]:\\{1,2}Users)[/\\]{1,2}([A-Za-z0-9][\w.-]{0,63})(?=[/\\])"
)


def _severity(repo: RepoContext) -> Severity:
    return Severity.MEDIUM if repo.visibility == "public" else Severity.LOW


def _terms(repo: RepoContext) -> dict[str, str]:
    """Výraz → jeho id v klíči nálezu (pořadí v `my_terms`, nikdy hodnota ani její hash).

    Klíč jde do reportů a do otisku pro allowlist; hash jména by šel uhodnout slovníkem.
    """
    ids: dict[str, str] = {}
    for index, term in enumerate(repo.config.my_terms):
        term = term.strip()
        if len(term) >= MIN_TERM and not any(t.casefold() == term.casefold() for t in ids):
            ids[term] = str(index)
    return ids


def _term_id(ids: dict[str, str], value: str) -> str:
    """Id výrazu pro nalezený text (shoda bez ohledu na velikost písmen)."""
    folded = value.casefold()
    for term, term_id in ids.items():
        if term.casefold() == folded or term.lower() == value.lower():
            return term_id
    return "?"


def _term_pattern(terms: Iterable[str]) -> re.Pattern[str] | None:
    ordered = sorted(terms, key=len, reverse=True)
    if not ordered:
        return None
    alt = "|".join(re.escape(t) for t in ordered)
    return re.compile(rf"(?<!\w)(?:{alt})(?!\w)", re.IGNORECASE)


def _ere_escape(term: str) -> str:
    """Escapování pro POSIX ERE (`git log -G`)."""
    return re.sub(r"([.\[\]()*+?{}|^$\\])", r"\\\1", term)


def _ere_term(term: str) -> str:
    """Výraz pro `git log -G` bez ohledu na velikost písmen i mimo ASCII (#266).

    `--regexp-ignore-case` gitu porovnává bajty, takže `Á` a `á` (dva bajty UTF-8) pro něj
    nejsou stejné písmeno. Písmena mimo ASCII proto dostanou výslovnou alternativu `(á|Á)`;
    přesnou shodu pak ověří Python (`re.IGNORECASE`).
    """
    out = []
    for char in term:
        variants = sorted({char, char.lower(), char.upper()})
        if char.isascii() or len(variants) == 1:
            out.append(_ere_escape(char))
        else:
            out.append("(" + "|".join(_ere_escape(v) for v in variants) + ")")
    return "".join(out)


def home_users(text: str) -> Iterator[tuple[int, str]]:
    """(řádek, uživatel) pro absolutní cesty do domovské složky, kromě vzorových jmen."""
    for lineno, line in enumerate(text.splitlines(), 1):
        if "/home" not in line and "Users" not in line:
            continue
        for m in HOME_PATH.finditer(line):
            name = m.group(1)
            if not is_placeholder_user(name) and not name.startswith("$"):
                yield lineno, name


def _own_home_term() -> str | None:
    """Domovská složka uživatele (`/home/<login>`), pokud prozrazuje skutečné jméno."""
    home = str(Path.home())
    for root in HOME_ROOTS:
        if home.startswith(root):
            name = home[len(root) :].split("/", 1)[0]
            if name and not is_placeholder_user(name):
                return root + name
    return None


def _added_lines(lines: Iterable[str]) -> Iterator[tuple[str, str, int, str]]:
    """(commit, cesta, řádek, text) přidaných řádků z `git log -p -U0`."""
    commit = ""
    path: str | None = None
    lineno = 0
    in_header = False
    for raw in lines:
        if raw.startswith("\0commit "):
            commit, path, in_header = raw[8:].split(" ", 1)[0], None, False
            continue
        if raw.startswith("diff --git "):
            path, in_header = None, True
            continue
        if in_header:
            if raw.startswith("+++ "):
                target = raw[4:].strip()
                path = target[2:] if target.startswith("b/") else None
            elif raw.startswith("@@"):
                in_header = False
            if in_header:
                continue
        if raw.startswith("@@"):
            m = re.search(r"\+(\d+)", raw)
            lineno = int(m.group(1)) if m else 0
            continue
        if raw.startswith("+") and path is not None:
            yield commit, path, lineno, raw[1:]
            lineno += 1


@register
class PersonalData(Check):
    id = "personal-data"
    title = N_("Osobní údaje v souborech a historii")
    severity = Severity.LOW
    category = Category.SECURITY

    def run(self, repo: RepoContext) -> list[Finding]:
        severity = _severity(repo)
        findings: list[Finding] = []
        reported: set[tuple[str, str]] = set()  # (id výrazu, cesta)
        terms = _terms(repo)
        pattern = _term_pattern(terms)
        own_home = _own_home_term()
        own_name = own_home.rsplit("/", 1)[-1] if own_home else None

        def add(finding: Finding) -> bool:
            findings.append(finding)
            return len(findings) >= MAX_FINDINGS

        for rel in repo.tracked_files:
            suffix = PurePosixPath(rel).suffix.lower()
            if suffix in METADATA_EXT:
                if self._metadata(repo, rel, suffix, severity, add):
                    return findings
                continue
            text = repo.read_text(rel)
            if not text:
                continue
            for lineno, line in enumerate(text.splitlines(), 1):
                if pattern is None:
                    break
                for m in pattern.finditer(line):
                    fp = _term_id(terms, m.group(0))
                    if (fp, rel) in reported:
                        continue
                    reported.add((fp, rel))
                    msg = _("{path}:{line} obsahuje tvůj výraz {term}").format(
                        path=rel, line=lineno, term=mask_term(m.group(0))
                    )
                    finding = self.finding(
                        msg, severity=severity, path=rel, line=lineno, key=f"term:{fp}:{rel}"
                    )
                    if add(finding):
                        return findings
            # různí uživatelé se stejným počátečním písmenem jsou samostatné nálezy (#266);
            # klíč nese jen masku a pořadí v souboru, ne jméno ani jeho hash
            homes: dict[str, list[str]] = {}
            for lineno, name in home_users(text):
                masked_name = mask_term(name)
                same_mask = homes.setdefault(masked_name, [])
                if name in same_mask:
                    continue
                same_mask.append(name)
                if own_name is not None and name == own_name:
                    reported.add((OWN_HOME_ID, rel))  # historie ji pak nehlásí podruhé
                order = "" if len(same_mask) == 1 else f"#{len(same_mask)}"
                masked = "/…/" + masked_name + "/"
                msg = _("{path}:{line} obsahuje cestu do domovské složky {home}").format(
                    path=rel, line=lineno, home=masked
                )
                finding = self.finding(
                    msg,
                    severity=severity,
                    path=rel,
                    line=lineno,
                    key=f"home:{masked_name}{order}:{rel}",
                )
                if add(finding):
                    return findings
        history_terms = dict(terms)
        if own_home:
            history_terms[own_home] = OWN_HOME_ID
        findings.extend(
            self._history(repo, history_terms, reported, severity, MAX_FINDINGS - len(findings))
        )
        return findings

    def _metadata(
        self,
        repo: RepoContext,
        rel: str,
        suffix: str,
        severity: Severity,
        add: Callable[[Finding], bool],
    ) -> bool:
        target = repo.path / rel
        if not target.is_file() or target.is_symlink():
            return False
        # rozbitý nebo podvržený soubor nesmí shodit celou kontrolu
        try:
            if suffix in filemeta.IMAGE_EXT:
                gps = filemeta.image_has_gps(target)
                authors: list[str] = []
            else:
                gps, authors = False, filemeta.file_authors(target)
        except Exception:
            return False
        if gps:
            msg = _("obrázek {path} obsahuje GPS souřadnice místa pořízení").format(path=rel)
            return add(self.finding(msg, severity=severity, path=rel, key=f"gps:{rel}"))
        for n, author in enumerate(authors):
            msg = _("metadata souboru {path} obsahují autora {author}").format(
                path=rel, author=mask_term(author)
            )
            if add(self.finding(msg, severity=severity, path=rel, key=f"author:{n}:{rel}")):
                return True
        return False

    def _history(
        self,
        repo: RepoContext,
        terms: dict[str, str],
        reported: set[tuple[str, str]],
        severity: Severity,
        budget: int,
    ) -> list[Finding]:
        pattern = _term_pattern(terms)
        if pattern is None or budget <= 0 or (repo.head is None and not repo.git.branches()):
            return []
        timeout = repo.config.limits.history_timeout_s
        ere = "|".join(_ere_term(t) for t in terms)
        findings: list[Finding] = []
        complete = True
        # log jde od nejnovějšího: poslední výskyt = commit, který výraz přidal
        first: dict[tuple[str, str], tuple[str, str, int]] = {}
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
                "--regexp-ignore-case",
                f"-G{ere}",
                "--format=%x00commit %H",
                timeout=timeout,
            )
            for commit, path, lineno, text in _added_lines(lines):
                if PurePosixPath(path).suffix.lower() in METADATA_EXT:
                    continue  # binární formáty: metadata se čtou ze stromu
                for m in pattern.finditer(text):
                    value = m.group(0)
                    fp = _term_id(terms, value)
                    if (fp, path) in reported:
                        continue
                    first[(fp, path)] = (commit, value, lineno)
        except GitTimeout:
            complete = False
        except GitError:
            return []
        for (fp, path), (commit, value, lineno) in first.items():
            if len(findings) >= budget:
                break
            if fp == OWN_HOME_ID:
                msg = _("commit {commit} přidal cestu do tvé domovské složky · {path}").format(
                    commit=commit[:7], path=path
                )
            else:
                msg = _("commit {commit} přidal tvůj výraz {term} · {path}").format(
                    commit=commit[:7], term=mask_term(value), path=path
                )
            findings.append(
                self.finding(
                    msg,
                    severity=severity,
                    path=path,
                    line=lineno or None,
                    commit=commit,
                    key=f"term-history:{fp}:{path}",
                )
            )
        if not complete:
            findings.append(
                self.incomplete(
                    _("historie neprošla celá za {timeout:g} s").format(timeout=timeout)
                )
            )
        return findings
