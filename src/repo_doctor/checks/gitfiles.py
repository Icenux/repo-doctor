"""Podezřelé `.gitmodules` a `.gitattributes` (`gitmodules-gitattributes`).

Obsah, který může při běžné práci s gitem (klon se submoduly, checkout, diff, merge) vést
ke spuštění cizího kódu nebo k zápisu mimo repo. Jen čtení, nic se nespouští.
"""

from __future__ import annotations

import re
from pathlib import PurePosixPath

from repo_doctor.checks.base import Check, RepoContext, register
from repo_doctor.gitwrap import GitError
from repo_doctor.i18n import N_, _
from repo_doctor.masking import redact_url_credentials
from repo_doctor.models import Category, Finding, Severity

MAX_FINDINGS = 50
# vestavěné ovladače gitu bez externího programu (diff jen hlavičky bloků, merge interní)
BUILTIN_DIFF = {
    "ada", "bash", "bibtex", "cpp", "csharp", "css", "dts", "elixir", "fortran", "fountain",
    "golang", "html", "java", "kotlin", "markdown", "matlab", "objc", "pascal", "perl", "php",
    "python", "r", "ruby", "rust", "scheme", "tex",
}  # fmt: skip
BUILTIN_MERGE = {"text", "binary", "union"}
SAFE_DRIVERS = {"lfs"}
ATTR = re.compile(r"^(filter|diff|merge)=(\S+)$")


def _parts(path: str) -> list[str]:
    return [p for p in re.split(r"[\\/]", path) if p]


def path_problem(path: str) -> str | None:
    """Proč je cesta (nebo jméno) submodulu nebezpečná, jinak None."""
    if path.startswith("-"):
        return _("začíná pomlčkou (git ji může přečíst jako volbu)")
    if path.startswith(("/", "\\")) or re.match(r"^[A-Za-z]:[\\/]", path):
        return _("je absolutní")
    parts = _parts(path)
    if ".." in parts:
        return _("obsahuje „..“ (zápis mimo repo)")
    if any(p.lower().rstrip(". ") == ".git" for p in parts):
        return _("vede do .git (přepis konfigurace nebo hooků)")
    return None


@register
class GitFilesRisks(Check):
    id = "gitmodules-gitattributes"
    title = N_("Podezřelé .gitmodules a .gitattributes")
    severity = Severity.MEDIUM
    category = Category.SECURITY

    def run(self, repo: RepoContext) -> list[Finding]:
        findings: list[Finding] = []
        if ".gitmodules" in repo.tracked_set:
            findings.extend(self._gitmodules(repo))
        for path in repo.tracked_files:
            if PurePosixPath(path).name == ".gitattributes":
                findings.extend(self._gitattributes(repo, path))
        return findings[:MAX_FINDINGS]

    # -- .gitmodules ------------------------------------------------------
    def _gitmodules(self, repo: RepoContext) -> list[Finding]:
        try:
            # verze z indexu (jako ji uvidí klon), ne soubor ve stromu – ten může být symlink
            out = repo.git.run("config", "--blob", ":.gitmodules", "--null", "--list", check=False)
        except GitError:
            return []
        entries: dict[str, dict[str, str]] = {}
        for item in out.split("\0"):
            key, _sep, value = item.partition("\n")
            match = re.fullmatch(r"submodule\.(.+)\.([^.]+)", key)
            if match:
                entries.setdefault(match.group(1), {})[match.group(2).lower()] = value
        out_findings: list[Finding] = []
        for name, values in sorted(entries.items()):
            for what, value in (("name", name), ("path", values.get("path", ""))):
                problem = path_problem(value) if value else None
                if problem:
                    out_findings.append(
                        self.finding(
                            _("Submodul „{name}“: {what} {value} {problem}.").format(
                                name=name,
                                what=_("jméno") if what == "name" else _("cesta"),
                                value=value,
                                problem=problem,
                            ),
                            severity=Severity.HIGH,
                            path=".gitmodules",
                            key=f"gitmodules:{what}:{name}",
                        )
                    )
            url = values.get("url", "")
            url_problem = _url_problem(url)
            if url_problem:
                severity, message = url_problem
                out_findings.append(
                    self.finding(
                        _("Submodul „{name}“: URL {url} – {problem}.").format(
                            name=name, url=redact_url_credentials(url), problem=message
                        ),
                        severity=severity,
                        path=".gitmodules",
                        key=f"gitmodules:url:{name}",
                    )
                )
            update = values.get("update", "")
            if update.startswith("!"):
                out_findings.append(
                    self.finding(
                        _(
                            "Submodul „{name}“: update = {value} – vlastní příkaz při "
                            "`git submodule update` (git ho z .gitmodules nepřebírá, "
                            "ale někdo ho může chtít nastavit ručně)."
                        ).format(name=name, value=update),
                        path=".gitmodules",
                        key=f"gitmodules:update:{name}",
                    )
                )
        return out_findings

    # -- .gitattributes ---------------------------------------------------
    def _gitattributes(self, repo: RepoContext, path: str) -> list[Finding]:
        text = repo.read_text(path)
        if text is None:
            return []
        seen: set[tuple[str, str]] = set()
        out: list[Finding] = []
        for lineno, line in enumerate(text.splitlines(), start=1):
            stripped = line.strip()
            if not stripped or stripped.startswith("#"):
                continue
            for token in stripped.split()[1:]:
                match = ATTR.match(token)
                if not match:
                    continue
                kind, driver = match.group(1), match.group(2)
                if (
                    driver in SAFE_DRIVERS
                    or (kind == "diff" and driver in BUILTIN_DIFF)
                    or (kind == "merge" and driver in BUILTIN_MERGE)
                    or (kind, driver) in seen
                ):
                    continue
                seen.add((kind, driver))
                defined = _driver_defined(repo, kind, driver)
                if defined:
                    message = _(
                        "{attr}={driver}: ovladač je nastavený v konfiguraci gitu ({where}) "
                        "a git ho spustí při {when}"
                    )
                else:
                    message = _(
                        "{attr}={driver}: vlastní ovladač; sám nic nespustí, dokud ho někdo "
                        "nenastaví v konfiguraci gitu – nenastavuj ho podle návodu z cizího repa"
                    )
                out.append(
                    self.finding(
                        message.format(
                            attr=kind, driver=driver, where=defined or "", when=_when(kind)
                        ),
                        severity=Severity.MEDIUM if defined else Severity.LOW,
                        path=path,
                        line=lineno,
                        key=f"gitattributes:{path}:{kind}:{driver}",
                    )
                )
        return out


def _when(kind: str) -> str:
    return {
        "filter": _("checkoutu a přidání souborů"),
        "diff": _("diffu"),
        "merge": _("merge"),
    }[kind]


def _driver_defined(repo: RepoContext, kind: str, driver: str) -> str | None:
    """Je ovladač nastavený v lokální nebo globální konfiguraci? Vrací rozsah, nebo None.

    `--local`/`--global` čtou jen daný soubor, takže je neovlivní neutralizace přes `-c`."""
    pattern = (
        "^" + re.escape(f"{kind}.{driver}.") + "(clean|smudge|process|command|textconv|driver)$"
    )
    for scope in ("--local", "--global"):
        try:
            out = repo.git.run("config", scope, "--get-regexp", pattern, check=False)
        except GitError:
            continue
        if out.strip():
            return scope.lstrip("-")
    return None


def _url_problem(url: str) -> tuple[Severity, str] | None:
    if not url:
        return None
    low = url.lower()
    if url.startswith("-"):
        return Severity.HIGH, _("začíná pomlčkou, git ji může předat jako volbu (spuštění příkazu)")
    if low.startswith("ext::"):
        return Severity.HIGH, _("protokol ext:: spouští libovolný příkaz")
    if low.startswith("file://") or url.startswith("/"):
        return Severity.MEDIUM, _("místní soubor (file://) – klon čte z disku mimo repo")
    return None
