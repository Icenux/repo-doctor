"""Dockerfile hygiene. A missing .dockerignore and USER in the final stage are fixable automatically."""

from __future__ import annotations

import re
from datetime import date
from pathlib import PurePosixPath

from repo_doctor import templates
from repo_doctor.checks.base import Check, RepoContext, register
from repo_doctor.checks.ci_platforms import pipe_to_shell
from repo_doctor.eol import image_eol
from repo_doctor.models import Category, FileChange, Finding, Patch, Severity
from repo_doctor.secrets_scan import _looks_placeholder, entropy

NOT_SECRET_SUFFIX = re.compile(r"(?i)_(file|url|uri|path|dir|endpoint|host|name|user|username)$")
SECRET_NAME = re.compile(r"(?i)(pass(word)?|secret|token|api[_-]?key|private[_-]?key|credential)")


def looks_secret(name: str, value: str) -> bool:
    """Does the name=value pair look like a hard-coded secret (not a reference, path, URL)?"""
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
# short curl options followed by a value (`-okernel.tgz`, `-d key=1`, `-u user:x`)
_CURL_ARG_OPTS = frozenset("oduHAbcCeEFKmrTwxXyYzPQtU")
# commands that run another command (`sudo curl -k`, `env X=1 curl -k`)
_WRAPPERS = frozenset({"sudo", "doas", "env", "command", "exec", "time", "nohup", "nice"})


def _curl_insecure(args: list[str]) -> bool:
    """Does curl have `-k` among its short options? An option value (`-okernel.tgz`) does not count."""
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
                skip = i == len(arg) - 1  # the value is the next word
                break
    return False


def _insecure_download(command: str) -> bool:
    """`curl -k`, `wget --no-check-certificate` etc. – by tokens, without a regex over the whole line."""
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
    """Insert `USER 65534:65534` before the first CMD/ENTRYPOINT of the final stage (otherwise at the end).

    If the final stage has another `USER` after CMD/ENTRYPOINT (e.g. `USER root`), the later one
    would win – then the new line is added at the end of the file (#259).
    A line that continues the previous one (`\\` at the end) is not taken as an instruction start."""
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
    title = "Dockerfile hygiene"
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
                    "no .dockerignore – .git, .env and more end up in the build context",
                    severity=Severity.LOW,
                    path=".dockerignore",
                    key="dockerignore",
                    kind="dockerignore",
                    fixable=True,
                )
            )
        return findings

    def fix(self, repo: RepoContext, findings: list[Finding]) -> Patch | None:
        """.dockerignore and an unprivileged user in the final stage (`USER 65534:65534`, #196)
        in one patch. Tags, ADD from a URL and ENV stay suggestions (fixing them would need the
        network or knowledge of the application)."""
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
            parts.append(".dockerignore (.git, .env, build outputs)")
        users = sorted(
            {f.location.path for f in findings if f.key.endswith(":user") and f.location.path}
        )
        for path in users:
            old = repo.read_text(path)
            if old is not None:
                changes.append(
                    FileChange(path=path, action="replace", content=add_user(old), old=old)
                )
                parts.append(f"USER 65534:65534 in {path}")
        if not changes:
            return None
        if users:
            notes.append(
                "Check the build and the run: under the user nobody the app must not need a port below 1024 or writes outside its own directories (otherwise set their owner with COPY --chown)."
            )
        notes.append(
            "Dockerfile changes (tags, ADD from a URL, ENV) are only suggestions – make them by hand."
        )
        return Patch(
            check_id=self.id,
            title="Dockerfile hygiene: .dockerignore and USER"
            if users and len(parts) > len(users)
            else "Run the container without root (USER)"
            if users
            else "Add .dockerignore",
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
                            f"FROM {image} – {eol[0]} has had no security updates since {eol[1].isoformat()}",
                            title="Unsupported base image",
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
                            f"FROM {image} is not pinned to a digest – the image author can move the tag at any time",
                            title="Base image without a digest",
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
                            "FROM {image} – {tag}, the build is not reproducible".format(
                                image=image, tag="tag :latest" if tag else "no tag"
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
                                f"{instr} {name} contains a secret – it stays in the image layers",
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
                            "chmod 777 – anyone in the container can change the files",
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
                            "download without certificate verification (curl -k, --no-check-certificate) – the content can be tampered with",
                            path=path,
                            line=lineno,
                            key=f"{path}:insecure-download:{lineno}",
                            kind="insecure-download",
                        )
                    )
                if pipe := pipe_to_shell(rest):
                    findings.append(
                        self.finding(
                            f"RUN downloads a script and runs it right away ({pipe[:80]})",
                            title="curl | sh in a Dockerfile",
                            path=path,
                            line=lineno,
                            key=f"{path}:pipe:{lineno}",
                            kind="pipe-to-shell",
                        )
                    )
            elif instr == "EXPOSE" and any(p.split("/")[0] == "22" for p in rest.split()):
                # the first occurrence keeps the original key (allowlist), later ones in the file get a sequence number
                exposes += 1
                findings.append(
                    self.finding(
                        "EXPOSE 22 – an SSH server in the container; use docker exec for debugging",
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
                        "ADD from a URL – use RUN curl with a checksum check",
                        path=path,
                        line=lineno,
                        key=f"{path}:add:{lineno}",
                        kind="add-url",
                    )
                )
        if has_from and (final_user is None or final_user.split(":")[0] in {"root", "0"}):
            findings.append(
                self.finding(
                    "the container runs as root (no USER in the final stage)",
                    path=path,
                    key=f"{path}:user",
                    kind="root-user",
                )
            )
        # of the Dockerfile changes only USER is automatic (#196); tags, ADD from URL and ENV are suggestions
        return [f.model_copy(update={"fixable": f.key == f"{path}:user"}) for f in findings]


def _assignments(rest: str) -> list[tuple[str, str]]:
    if "=" not in rest.split(" ", 1)[0]:
        # ENV KEY value (older syntax)
        parts = rest.split(None, 1)
        return [(parts[0], parts[1].strip("\"'") if len(parts) > 1 else "")] if parts else []
    result = []
    for m in re.finditer(r"([A-Za-z_][A-Za-z0-9_]*)=(\"[^\"]*\"|'[^']*'|\S*)", rest):
        result.append((m.group(1), m.group(2).strip("\"'")))
    return result
