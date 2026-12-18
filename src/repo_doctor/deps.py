"""Závislosti: parsery manifestů a lockfilů, dotazy na OSV.dev a registry (PyPI, npm).

Ekosystémy pro OSV: PyPI, npm (i bun), crates.io, Go, Packagist (Composer), Maven (Gradle, Maven),
RubyGems, NuGet a Pub. Registry (zastaralé verze, licence, opuštěné balíčky) zná jen PyPI, npm
a crates.io – ostatní ekosystémy se v těch kontrolách tiše vynechají.
"""

from __future__ import annotations

import asyncio
import json
import re
import tomllib
from collections.abc import Callable
from dataclasses import dataclass, field, replace
from datetime import UTC, datetime
from pathlib import PurePosixPath
from typing import Any, Literal

from packaging.requirements import InvalidRequirement, Requirement
from packaging.specifiers import SpecifierSet
from packaging.utils import canonicalize_name
from packaging.version import InvalidVersion, Version

from repo_doctor.httpclient import HttpClient, HttpError
from repo_doctor.models import Severity

OsvEcosystem = Literal[
    "PyPI",
    "npm",
    "crates.io",
    "Go",
    "Packagist",
    "Maven",
    "RubyGems",
    "NuGet",
    "Pub",
    "GitHub Actions",
]
# Akce z workflow: OSV u nich neporovnává verze (vrací vše k balíčku), rozsahy se ověří tady.
ACTIONS_ECOSYSTEM: OsvEcosystem = "GitHub Actions"
# Vztah závislosti k projektu a k čemu slouží (#254). „unknown“, když to lockfile ani manifest neříká.
Relation = Literal["direct", "transitive", "unknown"]
Scope = Literal["runtime", "dev", "unknown"]

OSV_BATCH_URL = "https://api.osv.dev/v1/querybatch"
OSV_VULN_URL = "https://api.osv.dev/v1/vulns/{id}"
PYPI_URL = "https://pypi.org/pypi/{name}/json"
NPM_URL = "https://registry.npmjs.org/{name}/latest"
OSV_BATCH_SIZE = 1000


@dataclass(frozen=True)
class Dependency:
    ecosystem: OsvEcosystem
    name: str
    version: str
    source: str  # soubor, ze kterého pochází
    direct: bool = False
    # jen popis – do rovnosti ani hashe nevstupuje (klíče `vulns`, `licenses`… zůstávají stejné)
    relation: Relation = field(default="unknown", compare=False)
    scope: Scope = field(default="unknown", compare=False)


@dataclass
class Vuln:
    id: str
    severity: Severity
    summary: str = ""
    # opravené verze podle OSV: (ekosystém, normalizovaný název balíčku) → verze s opravou
    fixed: dict[tuple[str, str], list[str]] = field(default_factory=dict)
    # zasažené verze: (ekosystém, název) → rozsahy (introduced, fixed, last_affected) a výčet verzí
    ranges: dict[tuple[str, str], list[tuple[str, str | None, str | None]]] = field(
        default_factory=dict
    )
    versions: dict[tuple[str, str], list[str]] = field(default_factory=dict)


@dataclass
class Outdated:
    dep: Dependency
    latest: str
    level: Literal["major", "minor", "patch"]


@dataclass
class RegistryInfo:
    """Co o balíčku řekl registr (stejná odpověď jako pro zastaralé verze, žádný další dotaz)."""

    latest: str | None = None
    deprecated: str | None = None  # text z npm `deprecated`, nebo „Inactive“ z PyPI klasifikátorů
    last_release: datetime | None = None  # PyPI: nahrání souborů poslední verze


@dataclass
class DepsData:
    dependencies: list[Dependency] = field(default_factory=list)
    # akce GitHub Actions z workflow (verze podle tagu) – jen pro dotaz na OSV, ne do SBOM/lockfilů
    actions: list[Dependency] = field(default_factory=list)
    manifests: list[str] = field(default_factory=list)
    missing_locks: list[tuple[str, str]] = field(
        default_factory=list
    )  # (manifest, doporučený lock)
    # manifesty z `missing_locks`, které popisují publikovanou knihovnu (npm, PyPI) – lockfile
    # se do balíčku nedostane, chybějící zámek je u nich jen slabší nález (#253)
    library_manifests: set[str] = field(default_factory=set)
    vulns: dict[Dependency, list[Vuln]] = field(default_factory=dict)
    outdated: list[Outdated] = field(default_factory=list)
    licenses: dict[Dependency, str | None] = field(default_factory=dict)  # přímé závislosti
    # přímé závislosti jen pro vývoj/build (devDependencies, dev-dependencies, dependency-groups,
    # requirements-dev.txt) – licence se u nich nekontroluje, do distribuce nejdou
    dev_only: set[tuple[str, str]] = field(default_factory=set)
    license_errors: set[Dependency] = field(default_factory=set)  # registr neodpověděl
    registry: dict[Dependency, RegistryInfo] = field(default_factory=dict)  # přímé PyPI a npm
    # horní meze, které si projekt sám zapsal do `pyproject.toml` (`balicek<2`): novější verze
    # za mezí je vědomě odložená, ne zastaralá závislost (#285)
    caps: dict[str, SpecifierSet] = field(default_factory=dict)
    errors: list[str] = field(default_factory=list)
    network_done: bool = False


ReadText = Callable[[str], "str | None"]

LOCK_NAMES = {
    "uv.lock",
    "poetry.lock",
    "pdm.lock",
    "Pipfile.lock",
    "package-lock.json",
    "npm-shrinkwrap.json",
    "yarn.lock",
    "pnpm-lock.yaml",
    "bun.lockb",
    "bun.lock",
    "Cargo.lock",
    "go.sum",
    "composer.lock",
    "gradle.lockfile",
    "Gemfile.lock",
    "packages.lock.json",
    "pubspec.lock",
}
# soubory, které se čtou i ve složce `vendor/` (dřívější chování pro Python, npm, Rust a Go)
_ORIGINAL_NAMES = {
    "uv.lock", "poetry.lock", "pdm.lock", "package-lock.json", "npm-shrinkwrap.json",
    "yarn.lock", "pnpm-lock.yaml", "Cargo.lock", "go.sum", "pyproject.toml", "package.json",
    "Cargo.toml", "go.mod",
}  # fmt: skip
# manifesty (deklarované závislosti), ze kterých se bere, co je přímá závislost
MANIFEST_NAMES = {
    "pyproject.toml",
    "package.json",
    "Cargo.toml",
    "go.mod",
    "Pipfile",
    "composer.json",
    "Gemfile",
    "pubspec.yaml",
    "pom.xml",
    "libs.versions.toml",
}


# ---------------------------------------------------------------------- parsery
def _norm_py(name: str) -> str:
    return str(canonicalize_name(name))


POETRY_LOCAL_SOURCES = {"directory", "file", "git", "url"}


def _npm_entry(name: str, version: str) -> tuple[str, str] | None:
    """Normalizuje npm verzi; lokální a neregistrové zdroje (`file:`, `link:`, git…) vrací None."""
    if version.startswith("npm:"):  # alias: "npm:skutecny-nazev@1.2.3"
        target = version[4:]
        at = target.rfind("@")
        if at <= 0:
            return None
        name, version = target[:at], target[at + 1 :]
    if not version[:1].isdigit():
        return None  # file:, link:, git+…, github:…, URL
    return name, version


def parse_toml_packages(text: str, source: str, ecosystem: OsvEcosystem) -> list[Dependency]:
    """uv.lock, poetry.lock, Cargo.lock – pole [[package]] s name a version."""
    try:
        data = tomllib.loads(text)
    except tomllib.TOMLDecodeError:
        return []
    deps = []
    uv_scopes = _uv_scopes(data) if ecosystem == "PyPI" else {}
    for pkg in data.get("package", []):
        name, version = pkg.get("name"), pkg.get("version")
        if not name or not version:
            continue
        src = pkg.get("source")
        if ecosystem == "crates.io" and src is None:
            continue  # lokální crate (workspace)
        if isinstance(src, dict) and ({"editable", "virtual", "path", "directory"} & set(src)):
            continue  # samotný projekt (uv.lock)
        if isinstance(src, dict) and str(src.get("type", "")).lower() in POETRY_LOCAL_SOURCES:
            continue  # poetry: lokální/git/url balíček – v registru nemusí existovat
        name = _norm_py(name) if ecosystem == "PyPI" else name
        scope = _lock_group_scope(pkg) or uv_scopes.get(name, "unknown")
        deps.append(Dependency(ecosystem, name, str(version), source, scope=scope))
    return deps


def _lock_group_scope(pkg: dict[str, Any]) -> Scope | None:
    """poetry.lock a pdm.lock: `groups = ["main"]` (poetry 2), `["default"]` (pdm), nebo
    starší `category = "dev"` (poetry < 1.5). Bez těch polí None."""
    groups = pkg.get("groups")
    if isinstance(groups, list) and groups:
        return "runtime" if {"main", "default"} & {str(g) for g in groups} else "dev"
    category = pkg.get("category")
    if category in ("main", "dev"):
        return "runtime" if category == "main" else "dev"
    return None


def _uv_edges(pkg: dict[str, Any], key: str) -> list[str]:
    """Názvy balíčků z `dependencies` (seznam) nebo `optional-dependencies` / `dev-dependencies`
    (tabulka skupina → seznam) jednoho balíčku v uv.lock."""
    raw = pkg.get(key)
    lists = [raw] if isinstance(raw, list) else list(raw.values()) if isinstance(raw, dict) else []
    return [
        _norm_py(str(e["name"]))
        for items in lists
        if isinstance(items, list)
        for e in items
        if isinstance(e, dict) and e.get("name")
    ]


def _uv_scopes(data: dict[str, Any]) -> dict[str, Scope]:
    """uv.lock: co je běhová a co jen vývojová závislost (průchod grafem od projektu).

    Běhové je vše dosažitelné z `dependencies` a `optional-dependencies` projektu (extras se
    berou jako běhové), vývojové to, co je dosažitelné jen přes `dev-dependencies`. Balíček,
    na který nic nevede, zůstane bez údaje. Jiné lockfily (poetry, pdm) prázdný slovník."""
    packages = [p for p in data.get("package", []) if isinstance(p, dict) and p.get("name")]
    by_name: dict[str, list[dict[str, Any]]] = {}
    for pkg in packages:
        by_name.setdefault(_norm_py(str(pkg["name"])), []).append(pkg)
    roots = [
        p
        for p in packages
        if isinstance(p.get("source"), dict) and {"editable", "virtual"} & set(p["source"])
    ]
    if not roots:
        return {}

    def reach(start: list[str]) -> set[str]:
        seen: set[str] = set()
        todo = list(start)
        while todo:
            name = todo.pop()
            if name in seen:
                continue
            seen.add(name)
            for pkg in by_name.get(name, []):
                todo += _uv_edges(pkg, "dependencies") + _uv_edges(pkg, "optional-dependencies")
        return seen

    root_names = {_norm_py(str(p["name"])) for p in roots}
    runtime = reach(
        [
            n
            for p in roots
            for n in _uv_edges(p, "dependencies") + _uv_edges(p, "optional-dependencies")
        ]
    )
    dev = reach([n for p in roots for n in _uv_edges(p, "dev-dependencies")])
    out: dict[str, Scope] = dict.fromkeys(dev - root_names, "dev")
    out.update(dict.fromkeys(runtime - root_names, "runtime"))
    return out


_REQ_LINE = re.compile(
    r"^\s*([A-Za-z0-9][A-Za-z0-9._-]*)(?:\[[^\]]*\])?\s*==\s*([A-Za-z0-9.*+!_-]+)"
)


def is_requirements(path: str, suffixes: tuple[str, ...] = (".txt",)) -> bool:
    """Soubor požadavků pipu: `requirements*.txt`, `*-requirements.txt`, `*_requirements.txt`
    a cokoli s příponou ve složce `requirements/` (`requirements/base.txt`)."""
    p = PurePosixPath(path)
    name = p.name.lower()
    if not name.endswith(suffixes):
        return False
    stem = name.rsplit(".", 1)[0]
    return (
        name.startswith("requirements")
        or stem.endswith(("-requirements", "_requirements"))
        or "requirements" in (part.lower() for part in p.parts[:-1])
    )


def parse_requirements(text: str, source: str) -> list[Dependency]:
    deps = []
    for line in text.splitlines():
        line = line.split("#", 1)[0].strip()
        if not line or line.startswith(("-", "git+", "http")):
            continue
        m = _REQ_LINE.match(line)
        if m and "*" not in m.group(2):
            deps.append(Dependency("PyPI", _norm_py(m.group(1)), m.group(2), source, direct=True))
    return deps


def pyproject_direct(text: str) -> tuple[set[str], list[Dependency], bool]:
    """(názvy přímých závislostí, připnuté závislosti, má závislosti)."""
    try:
        data = tomllib.loads(text)
    except tomllib.TOMLDecodeError:
        return set(), [], False
    specs: list[str] = list(data.get("project", {}).get("dependencies", []) or [])
    for group in (data.get("project", {}).get("optional-dependencies", {}) or {}).values():
        specs.extend(group)
    for group in (data.get("dependency-groups", {}) or {}).values():
        specs.extend(s for s in group if isinstance(s, str))
    names: set[str] = set()
    pinned: list[Dependency] = []
    for spec in specs:
        try:
            req = Requirement(spec)
        except InvalidRequirement:
            continue
        names.add(_norm_py(req.name))
        pins = [
            s.version for s in req.specifier if s.operator in ("==", "===") and "*" not in s.version
        ]
        if pins:
            pinned.append(
                Dependency("PyPI", _norm_py(req.name), pins[0], "pyproject.toml", direct=True)
            )
    poetry = data.get("tool", {}).get("poetry", {}).get("dependencies", {}) or {}
    names.update(_norm_py(n) for n in poetry if n.lower() != "python")
    return names, pinned, bool(names)


def parse_package_lock(text: str, source: str) -> list[Dependency]:
    try:
        data = json.loads(text)
    except ValueError:
        return []
    deps: dict[tuple[str, str], Dependency] = {}
    packages = data.get("packages")
    if isinstance(packages, dict):
        for key, info in packages.items():
            if not key or "node_modules/" not in key or not isinstance(info, dict):
                continue
            if info.get("link"):
                continue
            if str(info.get("resolved", "")).startswith(("file:", "link:")):
                continue
            name = info.get("name") or key.rsplit("node_modules/", 1)[1]
            entry = _npm_entry(name, str(info.get("version") or ""))
            if entry:
                _add_npm(deps, entry, source, info, key.count("node_modules/") > 1)
    else:

        def walk(tree: dict[str, Any], nested: bool) -> None:
            for name, info in tree.items():
                if isinstance(info, dict) and info.get("version"):
                    entry = _npm_entry(name, str(info["version"]))
                    if entry:
                        _add_npm(deps, entry, source, info, nested)
                    walk(info.get("dependencies", {}) or {}, True)

        walk(data.get("dependencies", {}) or {}, False)
    return list(deps.values())


def _add_npm(
    deps: dict[tuple[str, str], Dependency],
    entry: tuple[str, str],
    source: str,
    info: dict[str, Any],
    nested: bool,
) -> None:
    """package-lock.json: `dev: true` = jen pro vývoj, jinak se instaluje i v produkci
    (`devOptional` se bere jako běhová – může přijít jako volitelná závislost produkčního balíčku).
    Stejný balíček na více místech stromu je běhový, je-li běhový kdekoli, a může být přímý,
    je-li kdekoli na nejvyšší úrovni."""
    scope: Scope = "dev" if info.get("dev") is True else "runtime"
    # balíček vnořený v `node_modules` jiného balíčku vidí jen ten balíček – přímý být nemůže
    relation: Relation = "transitive" if nested else "unknown"
    if entry in deps:
        if deps[entry].scope == "runtime":
            scope = "runtime"
        if deps[entry].relation == "unknown":
            relation = "unknown"
    deps[entry] = Dependency("npm", entry[0], entry[1], source, relation=relation, scope=scope)


_PNPM_KEY = re.compile(r"""^\s{2}['"]?/?((?:@[^/@\s'"]+/)?[^@\s'"/(][^@\s'"(]*)@(\d[^:'"(\s]*)""")
_PNPM_V5 = re.compile(r"""^\s{2}/((?:@[^/\s]+/)?[^/\s]+)/(\d[^:_\s(]*)""")


def parse_pnpm_lock(text: str, source: str) -> list[Dependency]:
    deps: dict[tuple[str, str], Dependency] = {}
    section = ""
    for line in text.splitlines():
        if line and not line.startswith(" "):
            section = line.rstrip(":").strip()
            continue
        if section not in ("packages", "snapshots"):
            continue
        m = _PNPM_KEY.match(line) or _PNPM_V5.match(line)
        if m:
            deps[(m.group(1), m.group(2))] = Dependency("npm", m.group(1), m.group(2), source)
    return list(deps.values())


LOCAL_PROTOCOLS = ("@workspace:", "@portal:", "@link:", "@file:", "@patch:")


def _yarn_name(spec: str) -> str | None:
    spec = spec.strip().strip('"')
    if any(p in spec for p in LOCAL_PROTOCOLS):
        return None  # lokální balíček workspace – nepatří do dotazu na OSV
    at = spec.find("@", 1)
    return spec[:at] if at > 0 else None


def parse_yarn_lock(text: str, source: str) -> list[Dependency]:
    deps: dict[tuple[str, str], Dependency] = {}
    current: str | None = None
    for line in text.splitlines():
        if not line.strip() or line.startswith("#"):
            continue
        if not line.startswith(" ") and line.rstrip().endswith(":"):
            first = line.rstrip()[:-1].split(",")[0]
            current = _yarn_name(first)
            if current == "__metadata":
                current = None
            continue
        stripped = line.strip()
        if current and (stripped.startswith("version ") or stripped.startswith("version:")):
            version = stripped.split(None, 1)[1].strip().strip('"') if " " in stripped else ""
            if version and version[0].isdigit():
                deps[(current, version)] = Dependency("npm", current, version, source)
            current = None
    return list(deps.values())


def parse_go_sum(text: str, source: str) -> list[Dependency]:
    deps: dict[tuple[str, str], Dependency] = {}
    for line in text.splitlines():
        parts = line.split()
        if len(parts) < 2 or parts[1].endswith("/go.mod"):
            continue
        version = parts[1].removeprefix("v").removesuffix("+incompatible")
        deps[(parts[0], version)] = Dependency("Go", parts[0], version, source)
    return list(deps.values())


# ------------------------------------------------------------- další ekosystémy (#166)
def jsonc_loads(text: str) -> Any:
    """JSON s komentáři a čárkami na konci (bun.lock). Řetězce zůstávají beze změny."""
    out: list[str] = []
    i, n = 0, len(text)
    while i < n:
        ch = text[i]
        if ch == '"':
            j = i + 1
            while j < n and text[j] != '"':
                j += 2 if text[j] == "\\" else 1
            out.append(text[i : j + 1])
            i = j + 1
        elif text.startswith("//", i):
            nl = text.find("\n", i)
            i = n if nl < 0 else nl
        elif text.startswith("/*", i):
            end = text.find("*/", i + 2)
            i = n if end < 0 else end + 2
        elif ch == "," and _closes_after(text, i + 1):
            i += 1  # čárka před `}` / `]` (i přes komentáře)
        else:
            out.append(ch)
            i += 1
    return json.loads("".join(out))


def _closes_after(text: str, i: int) -> bool:
    """Následuje po pozici `i` (přes mezery a komentáře) `}` nebo `]`? Lineárně, bez regexu."""
    n = len(text)
    while i < n:
        ch = text[i]
        if ch.isspace():
            i += 1
        elif text.startswith("//", i):
            nl = text.find("\n", i)
            i = n if nl < 0 else nl + 1
        elif text.startswith("/*", i):
            end = text.find("*/", i + 2)
            i = n if end < 0 else end + 2
        else:
            return ch in "}]"
    return False


def _scalar(value: object) -> str | None:
    """Hodnota z YAML jen jako jednoduchý skalár (str, int, float) – nikdy `str()` na kolekci
    (aliasy YAML by z ní udělaly obří řetězec)."""
    if isinstance(value, bool) or not isinstance(value, str | int | float):
        return None
    return str(value)


def _yaml_load(text: str) -> object:
    import yaml

    try:
        return yaml.safe_load(text)
    except (yaml.YAMLError, RecursionError):
        return None


def parse_bun_lock(text: str, source: str) -> list[Dependency]:
    """bun.lock (textový, JSONC): `packages` → `"klíč": ["název@verze", …]`."""
    try:
        data = jsonc_loads(text)
    except (ValueError, RecursionError):
        return []
    packages = data.get("packages") if isinstance(data, dict) else None
    deps: dict[tuple[str, str], Dependency] = {}
    for info in (packages or {}).values() if isinstance(packages, dict) else []:
        if not isinstance(info, list) or not info or not isinstance(info[0], str):
            continue
        spec = info[0]
        at = spec.rfind("@")
        if at <= 0:
            continue
        entry = _npm_entry(spec[:at], spec[at + 1 :])
        if entry:
            deps[entry] = Dependency("npm", entry[0], entry[1], source)
    return list(deps.values())


def parse_pipfile_lock(text: str, source: str) -> list[Dependency]:
    try:
        data = json.loads(text)
    except (ValueError, RecursionError):
        return []
    deps: list[Dependency] = []
    for section in ("default", "develop"):
        table = data.get(section) if isinstance(data, dict) else None
        for name, info in (table or {}).items() if isinstance(table, dict) else []:
            version = str(info.get("version") or "") if isinstance(info, dict) else ""
            if version.startswith("==") and "*" not in version:
                scope: Scope = "runtime" if section == "default" else "dev"
                deps.append(Dependency("PyPI", _norm_py(name), version[2:], source, scope=scope))
    return deps


def pipfile_direct(text: str) -> tuple[set[str], set[str]]:
    """(všechny přímé závislosti, jen vývojové) z Pipfile."""
    try:
        data = tomllib.loads(text)
    except tomllib.TOMLDecodeError:
        return set(), set()
    names: dict[str, set[str]] = {}
    for key in ("packages", "dev-packages"):
        table = data.get(key)
        names[key] = {_norm_py(n) for n in table} if isinstance(table, dict) else set()
    return names["packages"] | names["dev-packages"], names["dev-packages"]


def _composer_version(version: str) -> str | None:
    version = version.strip().removeprefix("v")
    return version if version[:1].isdigit() else None  # dev-master, větve


def parse_composer_lock(text: str, source: str) -> list[Dependency]:
    try:
        data = json.loads(text)
    except (ValueError, RecursionError):
        return []
    deps: list[Dependency] = []
    for section in ("packages", "packages-dev"):
        items = data.get(section) if isinstance(data, dict) else None
        for pkg in items if isinstance(items, list) else []:
            if not isinstance(pkg, dict) or not isinstance(pkg.get("name"), str):
                continue
            version = _composer_version(str(pkg.get("version") or ""))
            if version:
                scope: Scope = "runtime" if section == "packages" else "dev"
                deps.append(
                    Dependency("Packagist", pkg["name"].lower(), version, source, scope=scope)
                )
    return deps


def _composer_platform(name: str) -> bool:
    return name in ("php", "composer", "composer-plugin-api") or name.startswith(
        ("ext-", "lib-", "php-")
    )


def composer_direct(text: str) -> tuple[set[str], set[str], bool]:
    """(přímé závislosti, jen vývojové, je to projekt/aplikace) z composer.json."""
    try:
        data = json.loads(text)
    except (ValueError, RecursionError):
        return set(), set(), False
    if not isinstance(data, dict):
        return set(), set(), False
    out: dict[str, set[str]] = {}
    for key in ("require", "require-dev"):
        table = data.get(key)
        out[key] = (
            {str(n).lower() for n in table if not _composer_platform(str(n).lower())}
            if isinstance(table, dict)
            else set()
        )
    return out["require"] | out["require-dev"], out["require-dev"], data.get("type") == "project"


_GEM_SPEC = re.compile(r"^    ([A-Za-z0-9_.-]+) \(([0-9][^)\s]*)\)\s*$")
_GEM_DIRECT = re.compile(r"^  ([A-Za-z0-9_.-]+)(?:!|\s|$)")


def _gem_version(version: str) -> str:
    """`1.15.4-x86_64-linux` → `1.15.4` (platformu OSV nezná)."""
    return version.split("-", 1)[0]


def parse_gemfile_lock(text: str, source: str) -> list[Dependency]:
    deps: dict[tuple[str, str], Dependency] = {}
    section, specs = "", False
    for line in text.splitlines():
        if line and not line.startswith(" "):
            section, specs = line.strip(), False
            continue
        if section != "GEM":
            continue
        if line.strip() == "specs:":
            specs = True
            continue
        m = _GEM_SPEC.match(line) if specs else None
        if m:
            version = _gem_version(m.group(2))
            deps[(m.group(1), version)] = Dependency("RubyGems", m.group(1), version, source)
    return list(deps.values())


def gemfile_lock_direct(text: str) -> set[str]:
    """Přímé závislosti ze sekce DEPENDENCIES v Gemfile.lock."""
    names: set[str] = set()
    section = ""
    for line in text.splitlines():
        if line and not line.startswith(" "):
            section = line.strip()
        elif section == "DEPENDENCIES" and (m := _GEM_DIRECT.match(line)):
            names.add(m.group(1))
    return names


_GEMFILE_GEM = re.compile(r"""^\s*gem\s+['"]([A-Za-z0-9_.-]+)['"]""", re.M)


def gemfile_direct(text: str) -> set[str]:
    return set(_GEMFILE_GEM.findall(text))


def parse_nuget_lock(text: str, source: str) -> list[Dependency]:
    """packages.lock.json (NuGet): `dependencies.<framework>.<balíček>.resolved`."""
    try:
        data = json.loads(text)
    except (ValueError, RecursionError):
        return []
    frameworks = data.get("dependencies") if isinstance(data, dict) else None
    deps: dict[tuple[str, str], Dependency] = {}
    for packages in frameworks.values() if isinstance(frameworks, dict) else []:
        for name, info in packages.items() if isinstance(packages, dict) else []:
            if not isinstance(info, dict) or info.get("type") == "Project":
                continue
            version = str(info.get("resolved") or "")
            if version[:1].isdigit():
                key = (str(name), version)
                direct = info.get("type") == "Direct" or (key in deps and deps[key].direct)
                deps[key] = Dependency("NuGet", str(name), version, source, direct=direct)
    return list(deps.values())


def parse_pubspec_lock(text: str, source: str) -> tuple[list[Dependency], set[str]]:
    """pubspec.lock (YAML) → (balíčky z pub.dev, přímé jen vývojové). Git/path/sdk se vynechají."""
    data = _yaml_load(text)
    packages = data.get("packages") if isinstance(data, dict) else None
    deps: list[Dependency] = []
    dev: set[str] = set()
    for key, info in packages.items() if isinstance(packages, dict) else []:
        name = _scalar(key)
        if not name or not isinstance(info, dict) or info.get("source") != "hosted":
            continue
        version = _scalar(info.get("version")) or ""
        kind = _scalar(info.get("dependency")) or ""
        if not version[:1].isdigit():
            continue
        scope: Scope = (
            "runtime" if kind == "direct main" else "dev" if kind == "direct dev" else "unknown"
        )
        deps.append(
            Dependency("Pub", name, version, source, direct=kind.startswith("direct"), scope=scope)
        )
        if kind == "direct dev":
            dev.add(name)
    return deps, dev


def pubspec_info(text: str) -> tuple[set[str], bool]:
    """(přímé závislosti, je to aplikace = `publish_to: none`) z pubspec.yaml."""
    data = _yaml_load(text)
    if not isinstance(data, dict):
        return set(), False
    names: set[str] = set()
    for key in ("dependencies", "dev_dependencies"):
        table = data.get(key)
        if isinstance(table, dict):
            for raw in table:
                name = _scalar(raw)
                if name and name not in ("flutter", "flutter_test"):
                    names.add(name)
    publish_to = _scalar(data.get("publish_to")) or ""
    return names, publish_to.strip().lower() == "none"


_GRADLE_LOCK = re.compile(r"^([A-Za-z0-9_.-]+):([A-Za-z0-9_.-]+):([0-9][A-Za-z0-9_.+-]*)=")
_MAVEN_FIXED = re.compile(r"^[0-9][A-Za-z0-9_.+-]*$")  # bez rozsahů `[1,2)` a `+`


def parse_gradle_lockfile(text: str, source: str) -> list[Dependency]:
    deps: dict[tuple[str, str], Dependency] = {}
    for line in text.splitlines():
        m = _GRADLE_LOCK.match(line.strip())
        if m:
            name = f"{m.group(1)}:{m.group(2)}"
            deps[(name, m.group(3))] = Dependency("Maven", name, m.group(3), source)
    return list(deps.values())


def _catalog_version(raw: object) -> str:
    """Verze z katalogu: řetězec, nebo tabulka (`{ strictly = "4.12.0" }`, `require`, `prefer`)
    v knihovně i ve `[versions]`."""
    if isinstance(raw, dict):
        raw = next(
            (raw[k] for k in ("strictly", "require", "prefer") if isinstance(raw.get(k), str)),
            None,
        )
    return raw if isinstance(raw, str) else ""


def parse_version_catalog(text: str, source: str) -> list[Dependency]:
    """gradle/libs.versions.toml: `[libraries]` s pevnou verzí (přímo nebo přes `version.ref`)."""
    try:
        data = tomllib.loads(text)
    except tomllib.TOMLDecodeError:
        return []
    raw_versions = data.get("versions")
    versions: dict[str, Any] = raw_versions if isinstance(raw_versions, dict) else {}
    libraries = data.get("libraries")
    deps: list[Dependency] = []
    for spec in libraries.values() if isinstance(libraries, dict) else []:
        module, version = "", ""
        if isinstance(spec, str) and spec.count(":") == 2:
            group, artifact, version = spec.split(":")
            module = f"{group}:{artifact}"
        elif isinstance(spec, dict):
            module = str(spec.get("module") or "")
            if not module and spec.get("group") and spec.get("name"):
                module = f"{spec['group']}:{spec['name']}"
            raw = spec.get("version")
            if isinstance(raw, dict) and raw.get("ref"):
                raw = versions.get(str(raw["ref"]))
            version = _catalog_version(raw)
        if module.count(":") == 1 and _MAVEN_FIXED.match(version):
            deps.append(Dependency("Maven", module, version, source, direct=True))
    return deps


_POM_DEP = re.compile(r"<dependency>(.{0,2000}?)</dependency>", re.S)
_POM_PROPS = re.compile(r"<properties>(.{0,20000}?)</properties>", re.S)
_POM_PROP = re.compile(r"<([A-Za-z0-9_.-]{1,200})>\s*([^<\s]{1,200})\s*</\1>")


def _pom_tag(block: str, tag: str) -> str:
    m = re.search(rf"<{tag}>\s*([^<\s]{{1,300}})\s*</{tag}>", block)
    return m.group(1) if m else ""


def parse_pom(text: str, source: str) -> list[Dependency]:
    """pom.xml: `<dependency>` s pevnou verzí (i přes `${vlastnost}` z `<properties>`).

    Čte se regulárními výrazy s omezenou délkou, ne parserem XML (cizí vstup, entity)."""
    text = re.sub(r"<!--.{0,5000}?-->", "", text[:1_000_000], flags=re.S)
    props: dict[str, str] = {}
    if m := _POM_PROPS.search(text):
        props = dict(_POM_PROP.findall(m.group(1)))
    deps: dict[tuple[str, str], Dependency] = {}
    for m in _POM_DEP.finditer(text):
        block = m.group(1)
        group, artifact, version = (
            _pom_tag(block, t) for t in ("groupId", "artifactId", "version")
        )
        if version.startswith("${") and version.endswith("}"):
            version = props.get(version[2:-1], "")
        if group and artifact and "$" not in group + artifact and _MAVEN_FIXED.match(version):
            name = f"{group}:{artifact}"
            deps[(name, version)] = Dependency("Maven", name, version, source, direct=True)
    return list(deps.values())


# soubory požadavků jen pro vývoj a sestavení (`requirements-dev.txt`, `requirements-build.txt`)
_DEV_REQUIREMENTS = re.compile(r"(dev|test|lint|doc|build|packaging)")
# volitelné závislosti (`[project.optional-dependencies]`) jen pro vývoj a sestavení – do
# instalace balíčku se bez výslovného extra nedostanou (#285: `build = ["pyinstaller"]`)
DEV_EXTRAS = frozenset(
    {"dev", "develop", "development", "test", "tests", "testing", "lint", "linting", "doc",
     "docs", "build", "packaging", "typing", "ci"}
)  # fmt: skip


def dev_names(name: str, text: str) -> set[str]:
    """Názvy závislostí ze sekcí jen pro vývoj a build (bez normalizace ekosystému)."""
    out: set[str] = set()
    try:
        if name == "package.json":
            section = json.loads(text).get("devDependencies")
            out.update(section if isinstance(section, dict) else {})
        elif name == "Cargo.toml":
            data = tomllib.loads(text)
            for key in ("dev-dependencies", "build-dependencies"):
                table = data.get(key)
                if isinstance(table, dict):
                    out.update(
                        str(v.get("package", k)) if isinstance(v, dict) else str(k)
                        for k, v in table.items()
                    )
        elif name == "pyproject.toml":
            data = tomllib.loads(text)
            extras = data.get("project", {}).get("optional-dependencies", {}) or {}
            groups = [g for k, g in extras.items() if str(k).lower() in DEV_EXTRAS]
            for group in [*groups, *(data.get("dependency-groups", {}) or {}).values()]:
                for spec in group:
                    if isinstance(spec, str):
                        try:
                            out.add(_norm_py(Requirement(spec).name))
                        except InvalidRequirement:
                            continue
    except (ValueError, AttributeError, tomllib.TOMLDecodeError):
        return set()
    return out


def pyproject_caps(text: str) -> dict[str, SpecifierSet]:
    """Horní meze (`<`, `<=`) u závislostí v `pyproject.toml` – `[project].dependencies`,
    všechny extra a `dependency-groups`. Klíč je normalizovaný název balíčku."""
    try:
        data = tomllib.loads(text)
    except tomllib.TOMLDecodeError:
        return {}
    project = data.get("project", {}) or {}
    specs: list[object] = list(project.get("dependencies", []) or [])
    for groups in (project.get("optional-dependencies", {}), data.get("dependency-groups", {})):
        for group in (groups or {}).values():
            if isinstance(group, list):
                specs.extend(group)
    caps: dict[str, SpecifierSet] = {}
    for spec in specs:
        if not isinstance(spec, str):
            continue
        try:
            req = Requirement(spec)
        except InvalidRequirement:
            continue
        upper = ",".join(str(s) for s in req.specifier if s.operator in ("<", "<="))
        if upper:
            caps[_norm_py(req.name)] = SpecifierSet(upper)
    return caps


def held_back(caps: dict[str, SpecifierSet], dep: Dependency, latest: str) -> bool:
    """Nejnovější verze leží za horní mezí, kterou si projekt zapsal sám."""
    cap = caps.get(dep.name) if dep.ecosystem == "PyPI" else None
    if cap is None:
        return False
    try:
        return not cap.contains(Version(latest), prereleases=True)
    except InvalidVersion:
        return False


def _pyproject_runtime(text: str) -> set[str]:
    """Závislosti z `pyproject.toml`, které jdou do instalace: `[project].dependencies`,
    extra mimo `DEV_EXTRAS` a závislosti Poetry (bez skupin a `dependency-groups`)."""
    try:
        data = tomllib.loads(text)
    except tomllib.TOMLDecodeError:
        return set()
    project = data.get("project", {}) or {}
    specs: list[object] = list(project.get("dependencies", []) or [])
    for key, group in (project.get("optional-dependencies", {}) or {}).items():
        if str(key).lower() not in DEV_EXTRAS and isinstance(group, list):
            specs.extend(group)
    names: set[str] = set()
    for spec in specs:
        if not isinstance(spec, str):
            continue
        try:
            names.add(_norm_py(Requirement(spec).name))
        except InvalidRequirement:
            continue
    poetry = data.get("tool", {}).get("poetry", {}).get("dependencies", {}) or {}
    names.update(_norm_py(n) for n in poetry if n.lower() != "python")
    return names


def package_json_direct(text: str) -> tuple[set[str], bool]:
    try:
        data = json.loads(text)
    except ValueError:
        return set(), False
    names: set[str] = set()
    for key in ("dependencies", "devDependencies", "optionalDependencies"):
        section = data.get(key)
        if isinstance(section, dict):
            names.update(section)
    return names, bool(names)


# Soubory, podle kterých se projekt nasazuje jako aplikace (kontejner, Django, PaaS).
_APP_SIBLINGS = frozenset(
    {"Dockerfile", "Containerfile", "docker-compose.yml", "compose.yaml", "manage.py", "Procfile"}
)
_NPM_ENTRY = ("main", "exports", "module", "types", "typings", "files")


def package_json_is_library(text: str, siblings: set[str]) -> bool:
    """npm balíček určený k publikování (záměrně opatrně – v pochybnostech aplikace).

    Knihovna: má `name` a `version`, není `private`, popisuje, co se publikuje (`main`, `exports`,
    `module`, `types` nebo `files`), nemá `workspaces` ani skript `start` a vedle neleží soubory
    nasazení (Dockerfile, compose, Procfile).
    """
    try:
        data = json.loads(text)
    except ValueError:
        return False
    if not isinstance(data, dict) or siblings & _APP_SIBLINGS:
        return False
    if data.get("private") not in (None, False):
        return False  # `"private": true` (i jako řetězec) = aplikace, ne balíček
    if not (isinstance(data.get("name"), str) and isinstance(data.get("version"), str)):
        return False
    if "workspaces" in data:
        return False
    scripts = data.get("scripts")
    if isinstance(scripts, dict) and "start" in scripts:
        return False
    return any(data.get(key) for key in _NPM_ENTRY)


def pyproject_is_library(text: str, siblings: set[str]) -> bool:
    """Python balíček k publikování bez spouštěcího bodu (záměrně opatrně).

    Knihovna: má `[build-system]` a `[project]` s názvem, nemá `[project.scripts]`,
    `[project.gui-scripts]` ani `[tool.poetry.scripts]`, nemá klasifikátor
    `Private :: Do Not Upload`, `[tool.uv] package = false` a vedle neleží soubory nasazení.
    """
    try:
        data = tomllib.loads(text)
    except tomllib.TOMLDecodeError:
        return False
    project = data.get("project")
    if not isinstance(project, dict) or not isinstance(project.get("name"), str):
        return False
    if "build-system" not in data or siblings & _APP_SIBLINGS:
        return False
    if project.get("scripts") or project.get("gui-scripts"):
        return False

    def table(parent: dict[str, Any], key: str) -> dict[str, Any]:
        value = parent.get(key)
        return value if isinstance(value, dict) else {}

    tool = table(data, "tool")
    if table(tool, "poetry").get("scripts") or table(tool, "uv").get("package") is False:
        return False
    classifiers = project.get("classifiers") or []
    return not any(
        isinstance(c, str) and c.startswith("Private :: Do Not Upload") for c in classifiers
    )


def cargo_direct(text: str) -> set[str]:
    """Názvy přímých závislostí z Cargo.toml (i přejmenované přes `package = "…"`)."""
    try:
        data = tomllib.loads(text)
    except tomllib.TOMLDecodeError:
        return set()
    tables = [data.get(k) for k in ("dependencies", "dev-dependencies", "build-dependencies")]
    tables.append((data.get("workspace") or {}).get("dependencies"))
    names: set[str] = set()
    for table in tables:
        if not isinstance(table, dict):
            continue
        for key, spec in table.items():
            names.add(str(spec.get("package", key)) if isinstance(spec, dict) else str(key))
    return names


_GO_REQ = re.compile(
    r"^\s*(?:require\s+)?([\w.\-/~]+\.[\w.\-/~]+)\s+(v[\w.\-+]+)(\s*//\s*indirect)?", re.M
)


def go_direct(text: str) -> set[str]:
    return {m.group(1) for m in _GO_REQ.finditer(text) if not m.group(3)}


def _dir(path: str) -> str:
    parent = str(PurePosixPath(path).parent)
    return "" if parent == "." else parent + "/"


def collect(files: list[str], read_text: ReadText) -> DepsData:
    """Najde manifesty a lockfily (do hloubky 3, mimo fixtury) a vytáhne závislosti."""
    from repo_doctor.secrets_scan import is_excluded_path

    data = DepsData()
    present = {f for f in files if f.count("/") <= 3 and "node_modules/" not in f}
    by_dir: dict[str, set[str]] = {}
    for f in present:
        by_dir.setdefault(_dir(f), set()).add(PurePosixPath(f).name)
    direct_py: set[str] = set()
    direct_npm: set[str] = set()
    direct_other: set[tuple[str, str]] = set()  # (ekosystém, název) – mimo PyPI a npm
    dev: set[tuple[str, str]] = set()
    for f in sorted(present):
        name = PurePosixPath(f).name
        if name not in LOCK_NAMES and name not in MANIFEST_NAMES and not is_requirements(f):
            continue
        if is_excluded_path(f) and name not in LOCK_NAMES:
            continue
        if any(part in {"fixtures", "testdata", "__fixtures__"} for part in PurePosixPath(f).parts):
            continue
        if "vendor" in PurePosixPath(f).parts[:-1] and name not in _ORIGINAL_NAMES:
            continue  # composer/bundler: stažené závislosti, ne manifest projektu
        text = read_text(f)
        if text is None:
            continue
        siblings = by_dir.get(_dir(f), set())
        # workspace: lockfile bývá v nadřazené složce (npm/uv/cargo workspaces, monorepa)
        ancestors: set[str] = set(siblings)
        parent = PurePosixPath(_dir(f) or ".")
        while str(parent) not in (".", ""):
            parent = parent.parent
            ancestors |= by_dir.get("" if str(parent) == "." else str(parent) + "/", set())
        data.manifests.append(f)
        if name in ("uv.lock", "poetry.lock", "pdm.lock"):
            data.dependencies.extend(parse_toml_packages(text, f, "PyPI"))
        elif name == "Cargo.lock":
            data.dependencies.extend(parse_toml_packages(text, f, "crates.io"))
        elif name in ("package-lock.json", "npm-shrinkwrap.json"):
            data.dependencies.extend(parse_package_lock(text, f))
        elif name == "pnpm-lock.yaml":
            data.dependencies.extend(parse_pnpm_lock(text, f))
        elif name == "yarn.lock":
            data.dependencies.extend(parse_yarn_lock(text, f))
        elif name == "go.sum":
            data.dependencies.extend(parse_go_sum(text, f))
        elif name == "bun.lock":
            data.dependencies.extend(parse_bun_lock(text, f))
        elif name == "Pipfile.lock":
            data.dependencies.extend(parse_pipfile_lock(text, f))
        elif name == "Pipfile":
            names_pipenv, dev_pipenv = pipfile_direct(text)
            direct_py.update(names_pipenv)
            dev.update(("PyPI", n) for n in dev_pipenv)
            if names_pipenv and "Pipfile.lock" not in siblings:
                data.missing_locks.append((f, "Pipfile.lock"))
        elif name == "composer.lock":
            data.dependencies.extend(parse_composer_lock(text, f))
        elif name == "composer.json":
            names_php, dev_php, project = composer_direct(text)
            direct_other.update(("Packagist", n) for n in names_php)
            dev.update(("Packagist", n) for n in dev_php)
            if project and names_php and "composer.lock" not in siblings:
                data.missing_locks.append((f, "composer.lock"))
        elif name == "Gemfile.lock":
            data.dependencies.extend(parse_gemfile_lock(text, f))
            direct_other.update(("RubyGems", n) for n in gemfile_lock_direct(text))
        elif name == "Gemfile":
            gems = gemfile_direct(text)
            direct_other.update(("RubyGems", n) for n in gems)
            library = any(s.endswith(".gemspec") for s in siblings)
            if gems and not library and "Gemfile.lock" not in siblings:
                data.missing_locks.append((f, "Gemfile.lock"))
        elif name == "packages.lock.json":
            data.dependencies.extend(parse_nuget_lock(text, f))
        elif name == "pubspec.lock":
            pub, dev_pub = parse_pubspec_lock(text, f)
            data.dependencies.extend(pub)
            dev.update(("Pub", n) for n in dev_pub)
        elif name == "pubspec.yaml":
            names_pub, app = pubspec_info(text)
            direct_other.update(("Pub", n) for n in names_pub)
            if app and names_pub and "pubspec.lock" not in siblings:
                data.missing_locks.append((f, "pubspec.lock"))
        elif name == "gradle.lockfile":
            data.dependencies.extend(parse_gradle_lockfile(text, f))
        elif name == "libs.versions.toml":
            catalog = parse_version_catalog(text, f)
            data.dependencies.extend(catalog)
            direct_other.update(("Maven", d.name) for d in catalog)
        elif name == "pom.xml":
            pom = parse_pom(text, f)
            data.dependencies.extend(pom)
            direct_other.update(("Maven", d.name) for d in pom)
        elif is_requirements(f):
            reqs = parse_requirements(text, f)
            data.dependencies.extend(reqs)
            direct_py.update(d.name for d in reqs)
            if _DEV_REQUIREMENTS.search(name):
                dev.update(("PyPI", d.name) for d in reqs)
        elif name == "pyproject.toml":
            dev.update(("PyPI", n) for n in dev_names(name, text))
            data.caps.update(pyproject_caps(text))
            names, pinned, has = pyproject_direct(text)
            direct_py.update(names)
            if (
                has
                and not ancestors & {"uv.lock", "poetry.lock", "pdm.lock", "Pipfile.lock"}
                and not any(s.startswith("requirements") for s in siblings)
            ):
                data.missing_locks.append((f, "uv.lock"))
                data.dependencies.extend(pinned)
                if pyproject_is_library(text, siblings):
                    data.library_manifests.add(f)
        elif name == "package.json":
            dev.update(("npm", n) for n in dev_names(name, text))
            names_npm, has = package_json_direct(text)
            direct_npm.update(names_npm)
            if has and not ancestors & {
                "package-lock.json",
                "npm-shrinkwrap.json",
                "yarn.lock",
                "pnpm-lock.yaml",
                "bun.lockb",
                "bun.lock",
            }:
                data.missing_locks.append((f, "package-lock.json"))
                if package_json_is_library(text, siblings):
                    data.library_manifests.add(f)
        elif name == "Cargo.toml":
            dev.update(("crates.io", n) for n in dev_names(name, text))
            direct_other.update(("crates.io", n) for n in cargo_direct(text))
            is_app = f"{_dir(f)}src/main.rs" in present
            if is_app and "[dependencies]" in text and "Cargo.lock" not in ancestors:
                data.missing_locks.append((f, "Cargo.lock"))
        elif name == "go.mod":
            direct_other.update(("Go", n) for n in go_direct(text))
            if "require" in text and "go.sum" not in ancestors:
                data.missing_locks.append((f, "go.sum"))
    runtime = _runtime_names(files, read_text, present)
    data.dev_only = dev - runtime
    # ekosystémy, kde manifest nebo lockfile úplně říká, co je přímá závislost – ostatní jsou
    # tam tranzitivní (#254). Maven ne: pom.xml a katalog verzí nemusí pokrýt build.gradle.
    known = {e for e, _n in direct_other} | {d.ecosystem for d in data.dependencies if d.direct}
    known |= ({"PyPI"} if direct_py else set()) | ({"npm"} if direct_npm else set())
    known.discard("Maven")
    unique: dict[tuple[str, str, str], Dependency] = {}
    scopes: dict[tuple[str, str, str], set[str]] = {}
    nested: dict[tuple[str, str, str], bool] = {}  # všechny výskyty vnořené (package-lock)
    for d in data.dependencies:
        key = (d.ecosystem, d.name, d.version)
        scopes.setdefault(key, set()).add(d.scope)
        nested[key] = nested.get(key, True) and d.relation == "transitive"
        if key in unique:
            continue
        direct = (
            (d.ecosystem == "PyPI" and d.name in direct_py)
            or (d.ecosystem == "npm" and d.name in direct_npm)
            or (d.ecosystem, d.name) in direct_other
        )
        unique[key] = Dependency(d.ecosystem, d.name, d.version, d.source, direct or d.direct)
    data.dependencies = []
    for k, first in unique.items():
        d = replace(first, direct=first.direct and not nested[k])
        transitive = nested[k] or d.ecosystem in known
        data.dependencies.append(
            replace(
                d,
                relation="direct" if d.direct else "transitive" if transitive else "unknown",
                scope=_merged_scope(d, scopes[k], data.dev_only, runtime),
            )
        )
    data.actions = _workflow_actions(files, read_text)
    return data


def _merged_scope(
    dep: Dependency,
    seen: set[str],
    dev_only: set[tuple[str, str]],
    runtime: set[tuple[str, str]],
) -> Scope:
    """Běhová, je-li běhová v kterémkoli lockfilu; vývojová, jen když to říkají všechny.
    U přímé závislosti bez údaje z lockfilu rozhodne manifest (devDependencies, dependency-groups…)."""
    if "runtime" in seen:
        return "runtime"
    if seen == {"dev"}:
        return "dev"
    if dep.direct and (dep.ecosystem, dep.name) in dev_only:
        return "dev"
    if dep.direct and (dep.ecosystem, dep.name) in runtime:
        return "runtime"
    return "unknown"


def _workflow_actions(files: list[str], read_text: ReadText) -> list[Dependency]:
    from repo_doctor.checks.ci_security import WORKFLOW_DIRS, action_versions

    found: dict[tuple[str, str], Dependency] = {}
    for f in sorted(files):
        if not f.startswith(WORKFLOW_DIRS) or not f.endswith((".yml", ".yaml")):
            continue
        text = read_text(f)
        if text is None:
            continue
        for name, version in action_versions(text):
            found.setdefault((name, version), Dependency(ACTIONS_ECOSYSTEM, name, version, f))
    return list(found.values())


def _runtime_names(
    files: list[str], read_text: ReadText, present: set[str]
) -> set[tuple[str, str]]:
    """Přímé závislosti mimo vývojové sekce (aby `dev_only` nezahrnul i běhové)."""
    out: set[tuple[str, str]] = set()
    for f in present:
        name = PurePosixPath(f).name
        if name not in ("package.json", "Cargo.toml", "pyproject.toml") and not is_requirements(f):
            continue
        text = read_text(f)
        if text is None:
            continue
        if name == "package.json":
            try:
                data = json.loads(text)
            except ValueError:
                continue
            for key in ("dependencies", "optionalDependencies", "peerDependencies"):
                section = data.get(key) if isinstance(data, dict) else None
                if isinstance(section, dict):
                    out.update(("npm", n) for n in section)
        elif name == "Cargo.toml":
            try:
                table = tomllib.loads(text).get("dependencies")
            except tomllib.TOMLDecodeError:
                continue
            if isinstance(table, dict):
                out.update(
                    ("crates.io", str(v.get("package", k)) if isinstance(v, dict) else str(k))
                    for k, v in table.items()
                )
        elif name == "pyproject.toml":
            out.update(("PyPI", n) for n in _pyproject_runtime(text))
        elif not _DEV_REQUIREMENTS.search(name):
            out.update(("PyPI", d.name) for d in parse_requirements(text, f))
    return out


# ---------------------------------------------------------------------- síť
SEVERITY_MAP = {
    "CRITICAL": Severity.HIGH,
    "HIGH": Severity.HIGH,
    "MODERATE": Severity.MEDIUM,
    "MEDIUM": Severity.MEDIUM,
    "LOW": Severity.LOW,
}


async def osv_vulns(
    client: HttpClient, deps: list[Dependency], *, ttl: float
) -> dict[Dependency, list[str]]:
    result: dict[Dependency, list[str]] = {}
    for start in range(0, len(deps), OSV_BATCH_SIZE):
        chunk = deps[start : start + OSV_BATCH_SIZE]
        payload = {
            "queries": [
                {"package": {"name": d.name, "ecosystem": d.ecosystem}}
                | ({} if d.ecosystem == ACTIONS_ECOSYSTEM else {"version": d.version})
                for d in chunk
            ]
        }
        body = await client.post_json(OSV_BATCH_URL, payload, ttl=ttl)
        results = body.get("results", []) if isinstance(body, dict) else []
        for dep, res in zip(chunk, results, strict=False):
            ids = [v["id"] for v in (res or {}).get("vulns", []) or [] if "id" in v]
            if ids:
                result[dep] = ids
    return result


async def osv_details(client: HttpClient, vuln_id: str, *, ttl: float) -> Vuln:
    try:
        body = await client.get_json(OSV_VULN_URL.format(id=vuln_id), ttl=ttl)
    except HttpError:
        return Vuln(vuln_id, default_severity(vuln_id))
    sev_raw = str((body.get("database_specific") or {}).get("severity", "")).upper()
    severity = SEVERITY_MAP.get(sev_raw, Severity.MEDIUM)
    if vuln_id.startswith("MAL-"):
        severity = Severity.HIGH  # škodlivý balíček – vždy high, ať OSV uvádí cokoli
    ranges, versions = _affected(body)
    return Vuln(
        vuln_id,
        severity,
        str(body.get("summary", ""))[:200],
        _fixed_versions(body),
        ranges,
        versions,
    )


def default_severity(vuln_id: str) -> Severity:
    """Závažnost bez podrobností z OSV: škodlivé balíčky (`MAL-…`) high, ostatní medium."""
    return Severity.HIGH if vuln_id.startswith("MAL-") else Severity.MEDIUM


def _affected(
    body: dict[str, Any],
) -> tuple[
    dict[tuple[str, str], list[tuple[str, str | None, str | None]]],
    dict[tuple[str, str], list[str]],
]:
    """Rozsahy zasažených verzí z `affected` (pro ekosystémy, kde OSV verze neporovnává)."""
    ranges: dict[tuple[str, str], list[tuple[str, str | None, str | None]]] = {}
    versions: dict[tuple[str, str], list[str]] = {}
    for affected in body.get("affected") or []:
        pkg = affected.get("package") or {}
        eco, name = str(pkg.get("ecosystem") or ""), str(pkg.get("name") or "")
        if eco != ACTIONS_ECOSYSTEM or not name:
            continue
        key = (eco, name.lower())
        versions.setdefault(key, []).extend(str(v) for v in affected.get("versions") or [])
        for rng in affected.get("ranges") or []:
            if rng.get("type") not in ("ECOSYSTEM", "SEMVER"):
                continue
            start: str | None = None
            for event in rng.get("events") or []:
                if "introduced" in event:
                    start = str(event["introduced"])
                elif start is not None and ("fixed" in event or "last_affected" in event):
                    ranges.setdefault(key, []).append(
                        (start, event.get("fixed"), event.get("last_affected"))
                    )
                    start = None
            if start is not None:
                ranges.setdefault(key, []).append((start, None, None))
    return ranges, versions


def _series(version: str) -> tuple[Version, Version] | None:
    """`45` → [45, 46), `4.1` → [4.1, 4.2), `4.1.0` → [4.1.0, 4.1.0] (tag řady ukazuje na poslední)."""
    parts = version.split(".")
    try:
        low = Version(version)
    except InvalidVersion:
        return None
    if len(parts) >= 3:
        return low, low
    bumped = [*parts[:-1], str(int(parts[-1]) + 1)] if parts[-1].isdigit() else None
    return (low, Version(".".join(bumped))) if bumped else None


def action_affected(dep: Dependency, vuln: Vuln) -> bool:
    """Je verze akce (tag `v45` / `v4.1.0`) v rozsahu zranitelnosti? Tag řady (`v45`) ukazuje
    na její poslední verzi, takže je zasažený jen tehdy, když oprava v téže řadě nevyšla."""
    key = (dep.ecosystem, dep.name.lower())
    listed = vuln.versions.get(key, [])
    if dep.version in listed or f"v{dep.version}" in listed:
        return True
    series = _series(dep.version)
    if series is None:
        return False
    low, high = series
    exact = low == high
    for intro, fixed, last in vuln.ranges.get(key, []):
        try:
            start = Version("0" if intro in ("", "0") else intro.removeprefix("v"))
            end = Version(fixed.removeprefix("v")) if fixed else None
            last_v = Version(last.removeprefix("v")) if last else None
        except InvalidVersion:
            continue
        if exact:
            if start <= low and (end is None or low < end) and (last_v is None or low <= last_v):
                return True
        elif start < high and (end is None or end >= high) and (last_v is None or last_v >= low):
            return True
    return False


def _fixed_versions(body: dict[str, Any]) -> dict[tuple[str, str], list[str]]:
    """Verze, ve kterých je zranitelnost opravená (události `fixed` v rozsazích `affected`)."""
    result: dict[tuple[str, str], list[str]] = {}
    for affected in body.get("affected") or []:
        pkg = affected.get("package") or {}
        eco, name = str(pkg.get("ecosystem") or ""), str(pkg.get("name") or "")
        if not eco or not name:
            continue
        for rng in affected.get("ranges") or []:
            if rng.get("type") not in ("ECOSYSTEM", "SEMVER"):
                continue
            for event in rng.get("events") or []:
                fixed = event.get("fixed")
                if fixed:
                    result.setdefault((eco, norm_name(eco, name)), []).append(str(fixed))
    return result


def norm_name(ecosystem: str, name: str) -> str:
    return _norm_py(name) if ecosystem == "PyPI" else name


def fixed_in(dep: Dependency, vulns: list[Vuln]) -> str | None:
    """Nejnižší verze, která opravuje všechny zranitelnosti závislosti, kde oprava existuje.

    U každé zranitelnosti se bere nejnižší opravená verze vyšší než ta současná (jiná větev
    vydání téže řady opravená být nemusí); výsledek je nejvyšší z nich. `None` = oprava neexistuje.
    """
    sort_key: Callable[[str], Any] = maven_version_key if dep.ecosystem == "Maven" else _pep440_key
    current = sort_key(dep.version)
    if current is None:
        return None
    key = (dep.ecosystem, norm_name(dep.ecosystem, dep.name))
    targets: list[tuple[Any, str]] = []
    for vuln in vulns:
        candidates = [(k, raw) for raw in vuln.fixed.get(key, []) if (k := sort_key(raw))]
        higher = [c for c in candidates if c[0] > current]
        if higher:
            targets.append(min(higher))
    return max(targets)[1] if targets else None


def _pep440_key(raw: str) -> Version | None:
    try:
        return Version(raw)
    except InvalidVersion:
        return None


_MAVEN_VERSION = re.compile(r"(\d{1,18}+(?:\.\d{1,18}+){0,9}+)[.-]?+([A-Za-z0-9._-]{0,60}+)")
_MAVEN_QUALIFIER = re.compile(r"([A-Za-z]*+)[.-]?+(\d*+)(.*+)")
# pořadí kvalifikátorů podle Mavenu (ComparableVersion); neznámé (`jre`, `android`) jsou za `sp`
_MAVEN_RANKS = {
    "alpha": 0,
    "a": 0,
    "beta": 1,
    "b": 1,
    "milestone": 2,
    "m": 2,
    "rc": 3,
    "cr": 3,
    "snapshot": 4,
    "": 5,
    "ga": 5,
    "final": 5,
    "release": 5,
    "sp": 6,
}


def maven_version_key(raw: str) -> tuple[tuple[int, ...], int, int, str] | None:
    """Klíč pro porovnání verzí Mavenu i s kvalifikátorem (`31.0-jre`, `5.3.0.RELEASE`, `2.0-rc1`).

    Zjednodušené `ComparableVersion`: číselná část, pak pořadí kvalifikátoru a jeho číslo."""
    m = _MAVEN_VERSION.fullmatch(raw.strip())
    if m is None:
        return None
    release = tuple(int(p) for p in m.group(1).split("."))
    release = release + (0,) * (10 - len(release))
    q = _MAVEN_QUALIFIER.fullmatch(m.group(2).lower())
    if q is None:  # pragma: no cover – vzor přijme každý řetězec
        return None
    word, number, rest = q.groups()
    if not word and number:  # `1.0-2` = sestavení po vydání
        return release, 7, int(number), rest
    return release, _MAVEN_RANKS.get(word, 8), int(number or 0), word + rest


def compare_versions(current: str, latest: str) -> Literal["major", "minor", "patch"] | None:
    try:
        cur, new = Version(current), Version(latest)
    except InvalidVersion:
        return None
    if new <= cur or new.is_prerelease:
        return None
    c = [*cur.release, 0, 0, 0][:3]
    n = [*new.release, 0, 0, 0][:3]
    if n[0] != c[0]:
        return "major"
    if n[1] != c[1]:
        return "minor"
    return "patch"


def _parse_time(value: object) -> datetime | None:
    try:
        parsed = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    except ValueError:
        return None
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=UTC)


async def registry_info(client: HttpClient, dep: Dependency, *, ttl: float) -> RegistryInfo | None:
    if dep.ecosystem == "PyPI":
        body = await client.get_json(PYPI_URL.format(name=dep.name), ttl=ttl)
        info = body.get("info", {})
        classifiers = info.get("classifiers") or []
        inactive = any(str(c).startswith("Development Status :: 7") for c in classifiers)
        times = [
            t
            for t in (_parse_time(u.get("upload_time_iso_8601")) for u in body.get("urls") or [])
            if t
        ]
        return RegistryInfo(
            latest=str(info.get("version") or "") or None,
            deprecated="Inactive" if inactive else None,
            last_release=max(times, default=None),
        )
    if dep.ecosystem == "npm":
        name = dep.name.replace("/", "%2F")
        body = await client.get_json(NPM_URL.format(name=name), ttl=ttl)
        deprecated = body.get("deprecated")
        return RegistryInfo(
            latest=str(body.get("version") or "") or None,
            deprecated=str(deprecated)[:300] if deprecated else None,
        )
    return None


async def latest_version(client: HttpClient, dep: Dependency, *, ttl: float) -> str | None:
    info = await registry_info(client, dep, ttl=ttl)
    return info.latest if info else None


async def enrich(
    client: HttpClient,
    data: DepsData,
    *,
    ttl: float,
    want_vulns: bool = True,
    want_outdated: bool = True,
    want_licenses: bool = False,
    want_registry: bool = False,
    max_details: int = 50,
) -> None:
    """Doplní zranitelnosti (OSV batch) a zastaralé přímé závislosti. Chyby jen zaznamená."""
    if want_vulns and (data.dependencies or data.actions):
        try:
            found = await osv_vulns(client, data.dependencies + data.actions, ttl=ttl)
            ids = sorted({i for v in found.values() for i in v})[:max_details]
            details = dict(
                zip(
                    ids,
                    await asyncio.gather(*(osv_details(client, i, ttl=ttl) for i in ids)),
                    strict=True,
                )
            )
            for dep, vids in found.items():
                vulns = [details.get(i) or Vuln(i, default_severity(i)) for i in vids]
                if dep.ecosystem == ACTIONS_ECOSYSTEM:
                    vulns = [v for v in vulns if action_affected(dep, v)]
                if vulns:
                    data.vulns[dep] = vulns
        except HttpError as err:
            data.errors.append(f"OSV: {err}")
    if want_outdated or want_registry:
        direct = [d for d in data.dependencies if d.direct and d.ecosystem in ("PyPI", "npm")]

        async def one(dep: Dependency) -> None:
            try:
                info = await registry_info(client, dep, ttl=ttl)
            except HttpError as err:
                data.errors.append(f"{dep.ecosystem} {dep.name}: {err}")
                return
            if info is None:
                return
            if want_registry:
                data.registry[dep] = info
            level = compare_versions(dep.version, info.latest) if info.latest else None
            if (
                want_outdated
                and info.latest
                and level
                and not held_back(data.caps, dep, info.latest)
            ):
                data.outdated.append(Outdated(dep, info.latest, level))

        await asyncio.gather(*(one(d) for d in direct[:200]))
        data.outdated.sort(key=lambda o: (o.dep.ecosystem, o.dep.name))
    if want_licenses:
        from repo_doctor.licenses import LicenseUnavailable, fetch_license

        targets = [
            d
            for d in data.dependencies
            if d.direct
            and d.ecosystem in ("PyPI", "npm", "crates.io")
            and (d.ecosystem, d.name) not in data.dev_only
        ][:200]

        async def lic(d: Dependency) -> str | None:
            try:
                return await fetch_license(client, d, ttl=ttl)
            except LicenseUnavailable:
                data.license_errors.add(d)
                return None

        licences = await asyncio.gather(*(lic(d) for d in targets))
        data.licenses = {
            d: v for d, v in zip(targets, licences, strict=True) if d not in data.license_errors
        }
    data.network_done = True
