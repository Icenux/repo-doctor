"""Hygiena Dockerfile. Automaticky opravitelné je chybějící .dockerignore a USER ve finální fázi."""

from __future__ import annotations

import re
from datetime import date
from pathlib import PurePosixPath

from repo_doctor import templates
from repo_doctor.checks.base import Check, RepoContext, register
from repo_doctor.checks.ci_platforms import pipe_to_shell
from repo_doctor.eol import image_eol
from repo_doctor.i18n import N_, _
from repo_doctor.models import Category, FileChange, Finding, Patch, Severity
from repo_doctor.secrets_scan import _looks_placeholder, entropy

NOT_SECRET_SUFFIX = re.compile(r"(?i)_(file|url|uri|path|dir|endpoint|host|name|user|username)$")
SECRET_NAME = re.compile(r"(?i)(pass(word)?|secret|token|api[_-]?key|private[_-]?key|credential)")


def looks_secret(name: str, value: str) -> bool:
    """Vypadá dvojice jméno=hodnota jako natvrdo zapsané tajemství (ne odkaz, cesta, URL)?"""
    return bool(
        SECRET_NAME.search(name)
        and not NOT_SECRET_SUFFIX.search(name)
        and value
        and not value.startswith(("$", "/", "./", "{{"))
        and "://" not in value
        and not _looks_placeholder(value)
        and entropy(value) > 2.5
    )


_CHMOD_777 = re.compile(r"\bchmod\s+(-[A-Za-z]+\s+)*(0?777|a\+rwx)\b")
_INSECURE_FLAGS = ("--no-check-certificate", "--insecure")
# krátké volby curl, za kterými následuje hodnota (`-okernel.tgz`, `-d key=1`, `-u user:x`)
_CURL_ARG_OPTS = frozenset("oduHAbcCeEFKmrTwxXyYzPQtU")
# příkazy, které spouští další příkaz (`sudo curl -k`, `env X=1 curl -k`)
_WRAPPERS = frozenset({"sudo", "doas", "env", "command", "exec", "time", "nohup", "nice"})


def _curl_insecure(args: list[str]) -> bool:
    """Má curl mezi krátkými volbami `-k`? Hodnota volby (`-okernel.tgz`) se nepočítá."""
    skip = False
    for arg in args:
        if skip:
            skip = False
            continue
        if arg == "--":
            return False
        if not arg.startswith("-") or arg.startswith("--") or arg == "-":
            continue
        for i, flag in enumerate(arg[1:], start=1):
            if flag == "k":
                return True
            if flag in _CURL_ARG_OPTS:
                skip = i == len(arg) - 1  # hodnota je až další slovo
                break
    return False


def _insecure_download(command: str) -> bool:
    """`curl -k`, `wget --no-check-certificate` apod. – podle tokenů, bez regexu na celý řádek."""
    for part in re.split(r"&&|\|\||[;|]", command):
        tokens = part.split()
        if not tokens:
            continue
        if any(t in _INSECURE_FLAGS for t in tokens):
            return True
        names = [PurePosixPath(t).name for t in tokens]
        start = 0
        if names[0] in _WRAPPERS and "curl" in names:
            start = names.index("curl")  # `sudo -u root curl -k`, `env X=1 curl -k`
        if names[start] == "curl" and _curl_insecure(tokens[start + 1 :]):
            return True
    return False


def is_dockerfile(path: str) -> bool:
    name = PurePosixPath(path).name.lower()
    return (
        name == "dockerfile"
        or name.startswith("dockerfile.")
        or name.endswith(".dockerfile")
        or name == "containerfile"
    )


def _logical_lines(text: str) -> list[tuple[int, str]]:
    out: list[tuple[int, str]] = []
    buf, start = "", 0
    for i, line in enumerate(text.splitlines(), start=1):
        stripped = line.strip()
        if not buf and (not stripped or stripped.startswith("#")):
            continue
        if not buf:
            start = i
        if stripped.endswith("\\"):
            buf += stripped[:-1] + " "
            continue
        buf += stripped
        out.append((start, buf))
        buf = ""
    if buf:
        out.append((start, buf))
    return out


_RUN_INSTR = re.compile(r"^\s*(CMD|ENTRYPOINT)\b", re.IGNORECASE)
_FROM_INSTR = re.compile(r"^\s*FROM\b", re.IGNORECASE)
_USER_INSTR = re.compile(r"^\s*USER\b", re.IGNORECASE)


def add_user(text: str) -> str:
    """Vloží `USER 65534:65534` před první CMD/ENTRYPOINT finální fáze (jinak na konec).

    Je-li ve finální fázi za CMD/ENTRYPOINT ještě jiné `USER` (např. `USER root`), platilo by
    to pozdější – pak se nový řádek přidá na konec souboru (#259).
    Řádek, který je pokračováním předchozího (`\\` na konci), se za začátek instrukce nebere."""
    lines = text.splitlines(keepends=True)
    last_from, target = -1, -1
    user_after = False
    continued = False
    for i, line in enumerate(lines):
        body = line.rstrip("\r\n")
        if not continued:
            if _FROM_INSTR.match(body):
                last_from, target, user_after = i, -1, False
            elif _RUN_INSTR.match(body) and last_from >= 0 and target < 0:
                target = i
            elif _USER_INSTR.match(body) and target >= 0:
                user_after = True
        continued = body.rstrip().endswith("\\") and not body.lstrip().startswith("#")
    if user_after:
        target = -1
    eol = "\r\n" if "\r\n" in text else "\n"
    user = f"USER 65534:65534{eol}"
    if target < 0:
        return text + ("" if not text or text.endswith(("\n", "\r")) else eol) + user
    return "".join([*lines[:target], user, *lines[target:]])


@register
class DockerHygiene(Check):
    id = "docker-hygiene"
    title = N_("Hygiena Dockerfile")
    severity = Severity.MEDIUM
    category = Category.SECURITY
    fixable = True

    def run(self, repo: RepoContext) -> list[Finding]:
        dockerfiles = [f for f in repo.tracked_files if is_dockerfile(f)]
        if not dockerfiles:
            return []
        findings: list[Finding] = []
        for path in dockerfiles:
            text = repo.read_text(path)
            if text is not None:
                findings.extend(self._analyze(path, text, repo.now.date()))
        if not repo.exists(".dockerignore"):
            findings.append(
                self.finding(
                    _("chybí .dockerignore – do build contextu se dostane .git, .env a další"),
                    severity=Severity.LOW,
                    path=".dockerignore",
                    key="dockerignore",
                    kind="dockerignore",
                    fixable=True,
                )
            )
        return findings

    def fix(self, repo: RepoContext, findings: list[Finding]) -> Patch | None:
        """.dockerignore a neprivilegovaný uživatel ve finální fázi (`USER 65534:65534`, #196)
        v jednom patchi. Tagy, ADD z URL a ENV zůstávají návrhem (oprava by potřebovala síť
        nebo znalost aplikace)."""
        changes: list[FileChange] = []
        parts: list[str] = []
        notes: list[str] = []
        if any(f.key == "dockerignore" for f in findings):
            content = templates.render(
                "dockerignore", templates.DOCKERIGNORE, repo.config.templates_dir
            )
            changes.append(
                FileChange(
                    path=".dockerignore",
                    action="create",
                    content=content,
                    old=repo.read_text(".dockerignore"),
                )
            )
            parts.append(_(".dockerignore (.git, .env, build výstupy)"))
        users = sorted(
            {f.location.path for f in findings if f.key.endswith(":user") and f.location.path}
        )
        for path in users:
            old = repo.read_text(path)
            if old is not None:
                changes.append(
                    FileChange(path=path, action="replace", content=add_user(old), old=old)
                )
                parts.append(_("USER 65534:65534 v {path}").format(path=path))
        if not changes:
            return None
        if users:
            notes.append(
                _(
                    "Ověř build a běh: aplikace pod uživatelem nobody nesmí potřebovat port pod 1024 ani zápis mimo vlastní adresáře (jinak jim nastav vlastníka přes COPY --chown)."
                )
            )
        notes.append(
            _("Úpravy Dockerfile (tagy, ADD z URL, ENV) jsou jen návrh – proveď je ručně.")
        )
        return Patch(
            check_id=self.id,
            title=_("Hygiena Dockerfile: .dockerignore a USER")
            if users and len(parts) > len(users)
            else _("Spouštět kontejner bez roota (USER)")
            if users
            else _("Přidat .dockerignore"),
            summary=", ".join(parts),
            changes=changes,
            notes=notes,
        )

    def _analyze(self, path: str, text: str, today: date) -> list[Finding]:
        findings: list[Finding] = []
        stages: set[str] = set()
        final_user: str | None = None
        has_from = False
        exposes = 0
        for lineno, line in _logical_lines(text):
            instr, _sep, rest = line.partition(" ")
            instr = instr.upper()
            rest = rest.strip()
            if instr == "FROM":
                has_from = True
                final_user = None
                args = [a for a in rest.split() if not a.startswith("--")]
                if not args:
                    continue
                image = args[0]
                if len(args) >= 3 and args[1].lower() == "as":
                    stages.add(args[2].lower())
                if image.lower() in stages or image == "scratch" or "$" in image:
                    continue
                name = image.split("@", 1)[0]
                tag = name.rsplit(":", 1)[1] if ":" in name.rsplit("/", 1)[-1] else None
                if eol := image_eol(image, today):
                    findings.append(
                        self.finding(
                            _(
                                "FROM {image} – {series} nemá od {date} bezpečnostní aktualizace"
                            ).format(image=image, series=eol[0], date=eol[1].isoformat()),
                            title=_("Základní image bez podpory"),
                            path=path,
                            line=lineno,
                            key=f"{path}:eol:{eol[0]}",
                            kind="image-eol",
                        )
                    )
                if "@" in image:
                    continue
                if tag is not None and tag != "latest":
                    findings.append(
                        self.finding(
                            _(
                                "FROM {image} není připnutý na digest – tag může autor image kdykoli přesunout"
                            ).format(image=image),
                            title=_("Základní image bez digestu"),
                            severity=Severity.LOW,
                            path=path,
                            line=lineno,
                            key=f"{path}:digest:{image}",
                            kind="image-digest",
                        )
                    )
                elif tag is None or tag == "latest":
                    findings.append(
                        self.finding(
                            _("FROM {image} – {tag}, build není reprodukovatelný").format(
                                image=image, tag=_("tag :latest") if tag else _("bez tagu")
                            ),
                            path=path,
                            line=lineno,
                            key=f"{path}:from:{image}",
                            kind="image-unpinned",
                        )
                    )
            elif instr == "USER":
                final_user = rest.split()[0] if rest else None
            elif instr in {"ENV", "ARG"}:
                for name, value in _assignments(rest):
                    if looks_secret(name, value):
                        findings.append(
                            self.finding(
                                _(
                                    "{instr} {name} obsahuje tajemství – zůstane ve vrstvách image"
                                ).format(instr=instr, name=name),
                                severity=Severity.HIGH,
                                path=path,
                                line=lineno,
                                key=f"{path}:{instr}:{name}",
                                kind="env-secret",
                            )
                        )
            elif instr == "RUN":
                if _CHMOD_777.search(rest):
                    findings.append(
                        self.finding(
                            _("chmod 777 – soubory může měnit kdokoli v kontejneru"),
                            severity=Severity.LOW,
                            path=path,
                            line=lineno,
                            key=f"{path}:chmod-777:{lineno}",
                            kind="chmod-777",
                        )
                    )
                if _insecure_download(rest):
                    findings.append(
                        self.finding(
                            _(
                                "stahování bez ověření certifikátu (curl -k, "
                                "--no-check-certificate) – obsah jde podvrhnout"
                            ),
                            path=path,
                            line=lineno,
                            key=f"{path}:insecure-download:{lineno}",
                            kind="insecure-download",
                        )
                    )
                if pipe := pipe_to_shell(rest):
                    findings.append(
                        self.finding(
                            _("RUN stahuje skript a rovnou ho spouští ({cmd})").format(
                                cmd=pipe[:80]
                            ),
                            title=_("curl | sh v Dockerfile"),
                            path=path,
                            line=lineno,
                            key=f"{path}:pipe:{lineno}",
                            kind="pipe-to-shell",
                        )
                    )
            elif instr == "EXPOSE" and any(p.split("/")[0] == "22" for p in rest.split()):
                # první výskyt má původní klíč (allowlist), další v souboru pořadové číslo
                exposes += 1
                findings.append(
                    self.finding(
                        _("EXPOSE 22 – SSH server v kontejneru; na ladění použij docker exec"),
                        severity=Severity.LOW,
                        path=path,
                        line=lineno,
                        key=f"{path}:expose-22" + (f":{exposes}" if exposes > 1 else ""),
                        kind="expose-22",
                    )
                )
            elif instr == "ADD" and re.search(r"\bhttps?://", rest):
                findings.append(
                    self.finding(
                        _("ADD z URL – použij RUN curl s ověřením kontrolního součtu"),
                        path=path,
                        line=lineno,
                        key=f"{path}:add:{lineno}",
                        kind="add-url",
                    )
                )
        if has_from and (final_user is None or final_user.split(":")[0] in {"root", "0"}):
            findings.append(
                self.finding(
                    _("kontejner běží pod rootem (ve finální fázi chybí USER)"),
                    path=path,
                    key=f"{path}:user",
                    kind="root-user",
                )
            )
        # z úprav Dockerfile je automatická jen USER (#196); tagy, ADD z URL a ENV jsou návrh
        return [f.model_copy(update={"fixable": f.key == f"{path}:user"}) for f in findings]


def _assignments(rest: str) -> list[tuple[str, str]]:
    if "=" not in rest.split(" ", 1)[0]:
        # ENV KEY value (starší syntaxe)
        parts = rest.split(None, 1)
        return [(parts[0], parts[1].strip("\"'") if len(parts) > 1 else "")] if parts else []
    result = []
    for m in re.finditer(r"([A-Za-z_][A-Za-z0-9_]*)=(\"[^\"]*\"|'[^']*'|\S*)", rest):
        result.append((m.group(1), m.group(2).strip("\"'")))
    return result
