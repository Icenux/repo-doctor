"""Dependencies in depth: out-of-sync lockfile, unpinned versions, install scripts and packages
their author abandoned or marked as deprecated (only this uses registry data from the scanner).

Manifests and lockfiles are untrusted input: they are read only as text/JSON/TOML, values are
type-checked and a failed parse means "skip this file", never a crash of the check.
"""

from __future__ import annotations

import json
import re
import tomllib
from pathlib import PurePosixPath
from typing import Any

from packaging.requirements import InvalidRequirement, Requirement

from repo_doctor.checks.base import Check, RepoContext, register
from repo_doctor.checks.deps import _require_network
from repo_doctor.deps import (
    _norm_py,
    cargo_direct,
    composer_direct,
    gemfile_direct,
    gemfile_lock_direct,
    parse_bun_lock,
    parse_gemfile_lock,
    parse_pnpm_lock,
    parse_yarn_lock,
    pipfile_direct,
    pubspec_info,
    pyproject_direct,
)
from repo_doctor.models import Category, Finding, Severity
from repo_doctor.words import count, plural

ABANDONED_YEARS = 3  # PyPI: last release older than this = abandoned package
MAX_NAMES = 8  # how many names are listed in the message (the full list is in `data`)
MAX_DEPTH = 3
_SKIP_DIRS = frozenset({"fixtures", "testdata", "__fixtures__", "node_modules", "vendor"})

_NPM_LOCKS = (
    "package-lock.json",
    "npm-shrinkwrap.json",
    "yarn.lock",
    "pnpm-lock.yaml",
    "bun.lock",
)
_PY_LOCKS = ("uv.lock", "poetry.lock", "pdm.lock")


def _dir(path: str) -> str:
    parent = str(PurePosixPath(path).parent)
    return "" if parent == "." else parent + "/"


def _files(repo: RepoContext, *names: str) -> list[str]:
    """Tracked files with the given names up to depth 3, excluding fixtures, `node_modules` and `vendor`."""
    return [
        f
        for f in repo.tracked_files
        if f.count("/") <= MAX_DEPTH
        and PurePosixPath(f).name in names
        and not _SKIP_DIRS & set(PurePosixPath(f).parts[:-1])
    ]


def _json(text: str | None) -> dict[str, Any]:
    try:
        data = json.loads(text) if text else None
    except (ValueError, RecursionError):
        return {}
    return data if isinstance(data, dict) else {}


def _toml(text: str | None) -> dict[str, Any]:
    try:
        return tomllib.loads(text) if text else {}
    except (tomllib.TOMLDecodeError, RecursionError, ValueError):
        return {}


def _section(data: dict[str, Any], key: str) -> dict[str, Any]:
    value = data.get(key)
    return value if isinstance(value, dict) else {}


def _names(names: list[str] | set[str]) -> str:
    shown = sorted(names)[:MAX_NAMES]
    more = len(names) - len(shown)
    return ", ".join(shown) + (f" (+{more})" if more > 0 else "")


# --------------------------------------------------------------------------- out-of-sync lock


def _npm_lock_names(name: str, text: str) -> set[str] | None:
    if name in ("package-lock.json", "npm-shrinkwrap.json"):
        data = _json(text)
        packages = _section(data, "packages")
        if packages:
            return {k.rsplit("node_modules/", 1)[1] for k in packages if "node_modules/" in k}
        legacy = _section(data, "dependencies")
        return set(legacy) if legacy else None
    parser = {"yarn.lock": parse_yarn_lock, "bun.lock": parse_bun_lock}.get(name, parse_pnpm_lock)
    found = {d.name for d in parser(text, name)}
    return found or None


def _declared_npm(data: dict[str, Any]) -> set[str]:
    names: set[str] = set()
    for key in ("dependencies", "devDependencies", "optionalDependencies"):
        for dep, spec in _section(data, key).items():
            if isinstance(dep, str) and not (
                isinstance(spec, str) and spec.startswith(("workspace:", "file:", "link:"))
            ):
                names.add(dep)
    return names


_DRIFT_MANIFESTS = (
    "package.json",
    "pyproject.toml",
    "Cargo.toml",
    "Pipfile",
    "composer.json",
    "Gemfile",
    "pubspec.yaml",
)


def _other_drift(
    repo: RepoContext, name: str, folder: str, text: str
) -> tuple[str, set[str]] | None:
    """Pipfile, composer.json, Gemfile and pubspec.yaml against their lockfile."""
    lock = {
        "Pipfile": "Pipfile.lock",
        "composer.json": "composer.lock",
        "Gemfile": "Gemfile.lock",
        "pubspec.yaml": "pubspec.lock",
    }[name]
    path = f"{folder}{lock}"
    if path not in repo.tracked_set:
        return None
    lock_text = repo.read_text(path) or ""
    if name == "Pipfile":
        data = _json(lock_text)
        if "default" not in data:
            return None
        locked = {_norm_py(str(n)) for key in ("default", "develop") for n in _section(data, key)}
        return path, pipfile_direct(text)[
            0
        ] - locked  # including git/editable packages without a version
    if name == "composer.json":
        packages = [
            p
            for key in ("packages", "packages-dev")
            for p in _json(lock_text).get(key) or []
            if isinstance(p, dict)
        ]
        locked = {
            str(p.get("name", "")).lower() for p in packages
        }  # including dev-* and path packages
        return path, composer_direct(text)[0] - locked
    if name == "Gemfile":
        locked = {d.name for d in parse_gemfile_lock(lock_text, path)}
        locked |= gemfile_lock_direct(lock_text)  # gems from GIT/PATH are only in DEPENDENCIES
        return path, gemfile_direct(text) - locked
    if "packages:" not in lock_text:
        return None
    locked = {
        line.strip().split(":", 1)[0]
        for line in lock_text.splitlines()
        if line.startswith("  ") and not line.startswith("   ")
    }  # all sources (hosted, git, path, sdk)
    return path, pubspec_info(text)[0] - locked


@register
class DepsLockDrift(Check):
    id = "deps-lock-drift"
    title = "Lockfile out of sync with the manifest"
    severity = Severity.MEDIUM
    category = Category.SECURITY

    def run(self, repo: RepoContext) -> list[Finding]:
        findings: list[Finding] = []
        for manifest in _files(repo, *_DRIFT_MANIFESTS):
            missing = self._missing(repo, manifest)
            if missing is None or not missing[1]:
                continue
            lock, names = missing
            findings.append(
                self.finding(
                    f"{manifest} declares {_names(names)}, but they are missing from {lock}: the lockfile is stale and installing from it will not get these packages.",
                    path=manifest,
                    key=manifest,
                    lockfile=lock,
                    missing=sorted(names),
                )
            )
        return findings

    def _missing(self, repo: RepoContext, manifest: str) -> tuple[str, set[str]] | None:
        """(lockfile, declared dependencies missing from it); None when they cannot be compared."""
        name, folder = PurePosixPath(manifest).name, _dir(manifest)
        text = repo.read_text(manifest)
        if text is None:
            return None
        if name == "package.json":
            data = _json(text)
            if "workspaces" in data or f"{folder}pnpm-workspace.yaml" in repo.tracked_set:
                return None  # workspace members have the lock at the root and their own names
            declared = _declared_npm(data)
            for lock in _NPM_LOCKS:
                if f"{folder}{lock}" in repo.tracked_set:
                    locked = _npm_lock_names(lock, repo.read_text(f"{folder}{lock}") or "")
                    return (f"{folder}{lock}", declared - locked) if locked is not None else None
            return None
        if name in ("Pipfile", "composer.json", "Gemfile", "pubspec.yaml"):
            return _other_drift(repo, name, folder, text)
        if name == "pyproject.toml":
            data = _toml(text)
            if _section(_section(_section(data, "tool"), "uv"), "workspace"):
                return None
            for lock in _PY_LOCKS:
                if f"{folder}{lock}" in repo.tracked_set:
                    packages = _toml(repo.read_text(f"{folder}{lock}")).get("package")
                    if not isinstance(packages, list):
                        return None
                    locked = {
                        _norm_py(p["name"])
                        for p in packages
                        if isinstance(p, dict) and isinstance(p.get("name"), str)
                    }
                    declared, _pinned, _has = pyproject_direct(text)
                    return f"{folder}{lock}", declared - locked
            return None
        if "[workspace]" in text or f"{folder}Cargo.lock" not in repo.tracked_set:
            return None
        packages = _toml(repo.read_text(f"{folder}Cargo.lock")).get("package")
        if not isinstance(packages, list):
            return None
        locked = {
            p["name"] for p in packages if isinstance(p, dict) and isinstance(p.get("name"), str)
        }
        return f"{folder}Cargo.lock", cargo_direct(text) - locked


# --------------------------------------------------------------------------- unpinned versions

_FLOATING = frozenset({"", "*", "x", "X", "latest"})
_GIT_PREFIX = ("git+", "git:", "github:", "gitlab:", "bitbucket:")
_NPM_SHORTHAND = re.compile(r"^[\w.-]{1,100}/[\w.-]{1,100}$")
_REQ_BARE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,200}(\[[^\]]{0,200}\])?\s*(;.*)?$")


def _git_without_ref(url: str) -> bool:
    """Git URL without `@ref` in the path (the user in `git@host` does not count, nor does `#egg=`)."""
    path = url.split("#", 1)[0].split("://", 1)[-1].split("/", 1)[-1]
    return "@" not in path


def _unpinned_npm(text: str) -> set[str]:
    out: set[str] = set()
    data = _json(text)
    for key in ("dependencies", "devDependencies", "optionalDependencies"):
        for dep, spec in _section(data, key).items():
            if not isinstance(dep, str) or not isinstance(spec, str):
                continue
            spec = spec.strip()
            git = spec.startswith(_GIT_PREFIX) or bool(_NPM_SHORTHAND.match(spec))
            if spec in _FLOATING or (git and "#" not in spec):
                out.add(dep)
    return out


def _unpinned_requirements(text: str) -> set[str]:
    out: set[str] = set()
    for raw in text.splitlines()[:5000]:
        line = raw.split(" #", 1)[0].strip()
        if not line or line.startswith("-") or len(line) > 500:
            continue
        if line.startswith("git+"):
            if _git_without_ref(line):
                out.add(line.split("#egg=")[-1] if "#egg=" in line else line[:80])
        elif _REQ_BARE.match(line):
            out.add(re.split(r"[\[;\s]", line, maxsplit=1)[0])
    return out


def _unpinned_pyproject(text: str) -> set[str]:
    data = _toml(text)
    specs: list[Any] = list(_section(data, "project").get("dependencies") or [])
    out: set[str] = set()
    for spec in specs:
        if not isinstance(spec, str):
            continue
        try:
            req = Requirement(spec)
        except InvalidRequirement:
            continue
        if req.url and req.url.startswith("git+") and _git_without_ref(req.url):
            out.add(req.name)
    return out


def _unpinned_cargo(text: str) -> set[str]:
    out: set[str] = set()
    data = _toml(text)
    for key in ("dependencies", "dev-dependencies", "build-dependencies"):
        for dep, spec in _section(data, key).items():
            if spec == "*" or (
                isinstance(spec, dict)
                and (
                    spec.get("version") == "*"
                    or ("git" in spec and not ({"rev", "tag"} & set(spec)))
                )
            ):
                out.add(str(dep))
    return out


@register
class DepsUnpinned(Check):
    id = "deps-unpinned"
    title = "Unpinned dependency versions"
    severity = Severity.LOW
    category = Category.MAINTENANCE

    def run(self, repo: RepoContext) -> list[Finding]:
        findings: list[Finding] = []
        names = ("package.json", "pyproject.toml", "Cargo.toml")
        paths = _files(repo, *names) + [
            f
            for f in repo.tracked_files
            if f.count("/") <= MAX_DEPTH
            and re.fullmatch(r"requirements[\w.-]*\.txt", PurePosixPath(f).name)
            and not _SKIP_DIRS & set(PurePosixPath(f).parts[:-1])
        ]
        for path in sorted(paths):
            text = repo.read_text(path)
            if text is None:
                continue
            name = PurePosixPath(path).name
            if name == "package.json":
                loose = _unpinned_npm(text)
            elif name == "pyproject.toml":
                loose = _unpinned_pyproject(text)
            elif name == "Cargo.toml":
                loose = _unpinned_cargo(text)
            else:
                loose = _unpinned_requirements(text)
            if not loose:
                continue
            findings.append(
                self.finding(
                    "{count} without a fixed version ({names}): a different code may be downloaded on every install.".format(
                        count=count(len(loose), "dependency", "dependencies"),
                        names=_names(loose),
                    ),
                    path=path,
                    key=path,
                    packages=sorted(loose),
                )
            )
        return findings


# --------------------------------------------------------------------------- install scripts

_IGNORE_SCRIPTS = re.compile(r"^\s*ignore-scripts\s*=\s*true\b", re.MULTILINE | re.IGNORECASE)


@register
class DepsInstallScripts(Check):
    id = "deps-install-scripts"
    title = "Dependencies running install scripts"
    severity = Severity.LOW
    category = Category.SECURITY

    def run(self, repo: RepoContext) -> list[Finding]:
        findings: list[Finding] = []
        for lock in _files(repo, "package-lock.json", "npm-shrinkwrap.json"):
            folder = _dir(lock)
            if any(
                _IGNORE_SCRIPTS.search(repo.read_text(rc) or "")
                for rc in (f"{folder}.npmrc", ".npmrc")
                if rc in repo.tracked_set
            ):
                continue
            packages = _section(_json(repo.read_text(lock)), "packages")
            scripted: dict[str, str] = {}  # package → label for the message
            for key, info in packages.items():
                if not (
                    key
                    and "node_modules/" in key
                    and isinstance(info, dict)
                    and info.get("hasInstallScript") is True
                ):
                    continue
                name = key.rsplit("node_modules/", 1)[1]
                scripted[name] = _platform_label(name, info)
            if not scripted:
                continue
            n = len(scripted)
            findings.append(
                self.finding(
                    plural(
                        n,
                        "{n} dependency runs its own scripts on install ({names}). A compromised package thus gets code execution on your machine already at npm install.",
                        "{n} dependencies run their own scripts on install ({names}). A compromised package thus gets code execution on your machine already at npm install.",
                    ).format(n=n, names=_names(set(scripted.values()))),
                    path=lock,
                    key=lock,
                    packages=sorted(scripted),
                )
            )
        return findings


def _platform_label(name: str, info: dict[str, Any]) -> str:
    """`fsevents (darwin only)` for an optional package limited to some systems (#285).

    It still counts – the script really runs on that system – but the message shows it does not elsewhere."""
    systems = info.get("os")
    if info.get("optional") is True and isinstance(systems, list) and systems:
        return "{name} ({systems} only)".format(
            name=name, systems=", ".join(str(s) for s in systems)
        )
    return name


# --------------------------------------------------------------------------- abandoned packages


@register
class DepsUnmaintained(Check):
    id = "deps-unmaintained"
    title = "Abandoned or deprecated packages"
    severity = Severity.MEDIUM
    category = Category.MAINTENANCE
    network = True

    def run(self, repo: RepoContext) -> list[Finding]:
        deps = _require_network(repo)
        findings: list[Finding] = []
        ordered = sorted(deps.registry.items(), key=lambda kv: (kv[0].ecosystem, kv[0].name))
        for dep, info in ordered:
            dev = (dep.ecosystem, dep.name) in deps.dev_only
            label = f"{dep.name} {dep.version} ({dep.ecosystem})"
            if info.deprecated:
                text = (
                    "the project is marked inactive on PyPI (Development Status: Inactive)."
                    if dep.ecosystem == "PyPI"
                    else f"the package is marked as deprecated: {info.deprecated}"
                )
                findings.append(
                    self.finding(
                        f"{label}: {text}",
                        severity=Severity.LOW if dev else Severity.MEDIUM,
                        path=dep.source,
                        key=f"{dep.ecosystem}:{dep.name}:deprecated",
                    )
                )
            elif info.last_release and not dev:
                years = (repo.now - info.last_release).days // 365
                if years >= ABANDONED_YEARS:
                    findings.append(
                        self.finding(
                            "{label}: the latest release is from {date}, {years} years ago.".format(
                                label=label, date=f"{info.last_release:%Y-%m-%d}", years=years
                            ),
                            severity=Severity.LOW,
                            path=dep.source,
                            key=f"{dep.ecosystem}:{dep.name}:abandoned",
                        )
                    )
        return findings
