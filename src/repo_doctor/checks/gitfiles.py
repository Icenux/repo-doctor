"""Suspicious `.gitmodules` and `.gitattributes` (`gitmodules-gitattributes`).

Content that can lead to running foreign code or writing outside the repo during ordinary git
work (clone with submodules, checkout, diff, merge). Read-only, nothing is run.
"""

from __future__ import annotations

import re
from pathlib import PurePosixPath

from repo_doctor.checks.base import Check, RepoContext, register
from repo_doctor.checks.git_config import HARMLESS_MERGE_DRIVERS
from repo_doctor.gitwrap import GitError
from repo_doctor.masking import redact_url_credentials
from repo_doctor.models import Category, Finding, Severity

MAX_FINDINGS = 50
# git's built-in drivers without an external program (diff only hunk headers, merge internal)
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
    """Why a submodule path (or name) is dangerous, otherwise None."""
    if path.startswith("-"):
        return "starts with a dash (git may read it as an option)"
    if path.startswith(("/", "\\")) or re.match(r"^[A-Za-z]:[\\/]", path):
        return "is absolute"
    parts = _parts(path)
    if ".." in parts:
        return "contains “..” (writes outside the repository)"
    if any(p.lower().rstrip(". ") == ".git" for p in parts):
        return "leads into .git (overwrites configuration or hooks)"
    return None


@register
class GitFilesRisks(Check):
    id = "gitmodules-gitattributes"
    title = "Suspicious .gitmodules and .gitattributes"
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
            # the version from the index (as a clone sees it), not the file in the tree – that may be a symlink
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
                            "Submodule “{name}”: {what} {value} {problem}.".format(
                                name=name,
                                what="name" if what == "name" else "path",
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
                        f"Submodule “{name}”: URL {redact_url_credentials(url)} – {message}.",
                        severity=severity,
                        path=".gitmodules",
                        key=f"gitmodules:url:{name}",
                    )
                )
            update = values.get("update", "")
            if update.startswith("!"):
                out_findings.append(
                    self.finding(
                        (
                            f"Submodule “{name}”: update = {update} – a custom command for "
                            "`git submodule update` (git does not take it from .gitmodules, "
                            "but someone may want you to configure it by hand)."
                        ),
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
                defined, entries = _driver_config(repo, kind, driver)
                if kind == "merge" and _harmless_merge(driver, entries):
                    continue  # `merge=ours` with the `true` driver: git runs nothing foreign
                if defined:
                    message = "{attr}={driver}: the driver is set in the git configuration ({where}) and git runs it on {when}"
                else:
                    message = "{attr}={driver}: a custom driver; it runs nothing until someone sets it in the git configuration – do not set it up following instructions from someone else's repository"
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
        "filter": "checkout and when adding files",
        "diff": "diff",
        "merge": "merge",
    }[kind]


def _driver_config(
    repo: RepoContext, kind: str, driver: str
) -> tuple[str | None, list[tuple[str, str | None]]]:
    """Driver settings in the local and global configuration.

    Returns the scope where the driver is set (first of `local`, `global`, otherwise None) and all
    its command options from both scopes. `--local`/`--global` read only the given file, so
    neutralisation via `-c` does not affect them."""
    pattern = (
        "^" + re.escape(f"{kind}.{driver}.") + "(clean|smudge|process|command|textconv|driver)$"
    )
    defined: str | None = None
    entries: list[tuple[str, str | None]] = []
    for scope in ("--local", "--global"):
        try:
            out = repo.git.run("config", scope, "-z", "--get-regexp", pattern, check=False)
        except GitError:
            continue
        found = [entry for entry in out.split("\0") if entry]
        if found and defined is None:
            defined = scope.lstrip("-")
        for entry in found:
            key, sep, value = entry.partition("\n")
            entries.append((key.lower(), value if sep else None))
    return defined, entries


def _harmless_merge(driver: str, entries: list[tuple[str, str | None]]) -> bool:
    """Merge driver set only as `driver = true`/`false` (#273), nothing else.

    An unset driver gets no exception (reported as LOW: instructions in the repo could set it)."""
    return bool(entries) and all(
        key == f"merge.{driver.lower()}.driver" and value in HARMLESS_MERGE_DRIVERS
        for key, value in entries
    )


def _url_problem(url: str) -> tuple[Severity, str] | None:
    if not url:
        return None
    low = url.lower()
    if url.startswith("-"):
        return Severity.HIGH, "starts with a dash, git may pass it on as an option (runs a command)"
    if low.startswith("ext::"):
        return Severity.HIGH, "the ext:: protocol runs an arbitrary command"
    if low.startswith("file://") or url.startswith("/"):
        return (
            Severity.MEDIUM,
            "local file (file://) – the clone reads from disk outside the repository",
        )
    return None
