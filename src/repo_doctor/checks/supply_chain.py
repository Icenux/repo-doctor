"""Supply chain (`supply-chain`): the ways third-party code gets into a project.

Dependency confusion (`--extra-index-url`, unscoped packages from a private registry), a tampered
lockfile (`resolved` outside the registry, missing `integrity`), a registry over `http://`,
`requirements` without hashes, committed executable binaries and `curl | sh` in Makefile and
`package.json`. Files are only read (text, JSON, TOML), nothing is run or downloaded.
"""

from __future__ import annotations

import json
import posixpath
import re
import tomllib
from collections.abc import Collection
from pathlib import PurePosixPath
from typing import Any
from urllib.parse import urlsplit

from repo_doctor.checks.base import Check, RepoContext, register
from repo_doctor.checks.ci_platforms import pipe_to_shell
from repo_doctor.deps import is_requirements
from repo_doctor.models import Category, Finding, Severity
from repo_doctor.words import count

MAX_FINDINGS = 50
MAX_DEPTH = 3
SKIP_DIRS = frozenset(
    {"fixtures", "testdata", "__fixtures__", "test-data", "node_modules", "vendor", "third_party"}
)
OFFICIAL_NPM = frozenset({"registry.npmjs.org", "registry.yarnpkg.com"})
# tarballs from a git hosting – a dependency from git, not from a registry (handled by
# `deps-unpinned`); other URLs on these hosts are a foreign registry like any other
GIT_TARBALLS = {
    "codeload.github.com": re.compile(
        r"^/[^/]+/[^/]+/(?:tar\.gz|zip|legacy\.tar\.gz|legacy\.zip)/[^/]+$"
    ),
    "github.com": re.compile(r"^/[^/]+/[^/]+/(?:archive|tarball|zipball)/.+$"),
    "gitlab.com": re.compile(r"^/.+/-/archive/.+$"),
    "bitbucket.org": re.compile(r"^/[^/]+/[^/]+/get/.+$"),
}
MAX_LINE = 4096  # longer lines (Makefile recipe) are not evaluated – generated or tampered content
LOCAL_HOSTS = frozenset({"localhost", "127.0.0.1", "::1"})
BINARY_SUFFIXES = (".jar", ".war", ".so", ".dll", ".exe", ".dylib", ".msi")
# common and verifiable wrappers (Gradle wrapper validation, Maven wrapper) – at the root and in a
# monorepo subfolder (`service/gradle/wrapper/gradle-wrapper.jar`), always only in their place and
# only with the wrapper settings next to them (jar → `*.properties` file the generator writes to
# the same folder)
BINARY_ALLOWED = {
    "gradle/wrapper/gradle-wrapper.jar": "gradle-wrapper.properties",
    ".mvn/wrapper/maven-wrapper.jar": "maven-wrapper.properties",
}


def is_build_wrapper(path: str, tracked: Collection[str]) -> bool:
    """Gradle/Maven wrapper jar in the place the tool generates it (also in a subfolder).

    Applies only with the expected layout: the same folder also has `*-wrapper.properties` in git.
    Name and path alone are not enough – a planted jar could otherwise hide behind the exception.
    """
    for jar, props in BINARY_ALLOWED.items():
        if path == jar or path.endswith("/" + jar):
            return f"{posixpath.dirname(path)}/{props}" in tracked
    return False


TEST_DIRS = SKIP_DIRS | {"test", "tests", "__tests__", "spec", "testing", "samples", "examples"}

_EXTRA_INDEX = re.compile(r"^\s*--extra-index-url[\s=]+(\S+)", re.M)
_INDEX_OPT = re.compile(
    r"^\s*(?:--index-url|-i|--extra-index-url|--find-links|-f)[\s=]+(\S+)", re.M
)
_PIP_CONF_EXTRA = re.compile(r"^\s*extra-index-url\s*=\s*(\S+)", re.M)
_PIP_CONF_URL = re.compile(r"^\s*(?:index-url|extra-index-url|find-links)\s*=\s*(\S+)", re.M)
_NPMRC_REGISTRY = re.compile(r"^\s*(?:(@[\w.-]+):)?registry\s*=\s*(\S+)", re.M)
_YARNRC_REGISTRY = re.compile(r"""npmRegistryServer:\s*['"]?([^'"\s]+)""")
_HTTP_URL = re.compile(r"""\bhttp://[^\s'"<>]+""")
_REQ_PIN = re.compile(r"^\s*[A-Za-z0-9][A-Za-z0-9._-]*(?:\[[^\]]*\])?\s*==", re.M)
_YARN_RESOLVED = re.compile(r'^\s+resolved\s+"([^"]+)"', re.M)
_UV_REGISTRY = re.compile(r'source\s*=\s*\{\s*registry\s*=\s*"([^"]+)"')
# recipe including continuation lines (`\` at the end); each line ends with `\n`, so linear
_MAKE_RECIPE = re.compile(r"^\t((?:[^\n]*\\\n)*[^\n]+)$", re.M)


def _git_tarball(host: str, path: str) -> bool:
    pattern = GIT_TARBALLS.get(host)
    return bool(pattern and pattern.match(path))


def _norm_index(url: str) -> str | None:
    """Index URL for exact comparison: lowercase scheme and host, path without trailing `/`."""
    try:
        parts = urlsplit(url.strip())
        host = (parts.hostname or "").lower()
        port = f":{parts.port}" if parts.port else ""
    except ValueError:
        return None
    if not parts.scheme or not host:
        return None
    return f"{parts.scheme.lower()}://{host}{port}{parts.path.rstrip('/')}"


def _uv_indexes(text: str, *, top_level: bool = False) -> set[str]:
    """Indexes the project declares itself: `[[tool.uv.index]]`, `index-url`, `extra-index-url`
    (in `[tool.uv]` and `[tool.uv.pip]` of pyproject.toml, or at the top level of `uv.toml`)."""
    try:
        data = tomllib.loads(text)
    except (tomllib.TOMLDecodeError, RecursionError):
        return set()
    uv = data if top_level else _table(_table(data, "tool"), "uv")
    tables = [uv, _table(uv, "pip")]
    urls: list[object] = []
    for table in tables:
        indexes = table.get("index")
        if isinstance(indexes, list):
            urls += [i.get("url") for i in indexes if isinstance(i, dict)]
        urls.append(table.get("index-url"))
        extra = table.get("extra-index-url")
        urls += extra if isinstance(extra, list) else [extra]
    return {n for u in urls if isinstance(u, str) and (n := _norm_index(u))}


def _table(data: dict[str, Any], key: str) -> dict[str, Any]:
    value = data.get(key)
    return value if isinstance(value, dict) else {}


PYPI_INDEX = "https://pypi.org/simple"


def _host(url: str) -> str:
    try:
        return (urlsplit(url).hostname or "").lower()
    except ValueError:
        return ""


def _insecure(url: str) -> bool:
    return url.lower().startswith("http://") and _host(url) not in LOCAL_HOSTS


def _skipped(path: str) -> bool:
    parts = PurePosixPath(path).parts
    return len(parts) - 1 > MAX_DEPTH or bool(SKIP_DIRS & set(parts[:-1]))


MAX_LOCK_ENTRIES = 200_000  # lockfile entries (including nested ones in version 1)


def _lock_entries(data: dict[str, Any]) -> list[tuple[str, dict[str, Any]]]:
    """Packages from `package-lock.json`: `packages` (versions 2 and 3), otherwise the `dependencies`
    tree (version 1, nested dependencies walked iteratively with a limit)."""
    packages = data.get("packages")
    if isinstance(packages, dict):
        return [
            (str(info.get("name") or key.rsplit("node_modules/", 1)[1]), info)
            for key, info in packages.items()
            if key and "node_modules/" in key and isinstance(info, dict)
        ]
    out: list[tuple[str, dict[str, Any]]] = []
    stack = [data.get("dependencies")]
    while stack and len(out) < MAX_LOCK_ENTRIES:
        deps = stack.pop()
        if not isinstance(deps, dict):
            continue
        for name, info in deps.items():
            if isinstance(info, dict) and len(out) < MAX_LOCK_ENTRIES:
                out.append((str(name), info))
                stack.append(info.get("dependencies"))
    return out


def yarn_entries(text: str) -> list[tuple[str, bool]]:
    """`yarn.lock` entries (yarn 1 format): (`resolved` URL, has `integrity`). Line by line."""
    out: list[tuple[str, bool]] = []
    resolved, integrity = "", False
    for line in text.splitlines():
        if line and not line[0].isspace():  # header of the next entry
            if resolved:
                out.append((resolved, integrity))
            resolved, integrity = "", False
            continue
        if m := _YARN_RESOLVED.match(line):
            resolved = m.group(1)
        elif line.lstrip().startswith("integrity "):
            integrity = True
    if resolved:
        out.append((resolved, integrity))
    return out


def _json(text: str | None) -> dict[str, Any]:
    try:
        data = json.loads(text) if text else None
    except (ValueError, RecursionError):
        return {}
    return data if isinstance(data, dict) else {}


@register
class SupplyChain(Check):
    id = "supply-chain"
    title = "Supply chain risks"
    severity = Severity.MEDIUM
    category = Category.SECURITY

    def run(self, repo: RepoContext) -> list[Finding]:
        findings: list[Finding] = []
        npm_hosts = self._npm_registries(repo, findings)
        for path in repo.tracked_files:
            if _skipped(path):
                continue
            name = PurePosixPath(path).name
            if is_requirements(path, (".txt", ".in")):
                findings += self._requirements(repo, path)
            elif name in ("pip.conf", "pip.ini"):
                findings += self._pip_conf(repo, path)
            elif name in ("package-lock.json", "npm-shrinkwrap.json"):
                findings += self._package_lock(repo, path, npm_hosts)
            elif name == "yarn.lock":
                findings += self._yarn_lock(repo, path, npm_hosts)
            elif name == "uv.lock":
                findings += self._uv_lock(repo, path)
            elif name == "pyproject.toml":
                findings += self._pyproject(repo, path)
            elif name in ("Makefile", "makefile", "GNUmakefile") or name.endswith(".mk"):
                findings += self._makefile(repo, path)
            elif name == "package.json":
                findings += self._package_scripts(repo, path)
        findings += self._binaries(repo)
        return findings[:MAX_FINDINGS]

    # ------------------------------------------------------------------ Python
    def _requirements(self, repo: RepoContext, path: str) -> list[Finding]:
        text = repo.read_text(path, limit_kb=1024)
        if text is None:
            return []
        out: list[Finding] = []
        for m in _EXTRA_INDEX.finditer(text):
            out.append(self._extra_index(path, text, m.group(1)))
        out += self._http_urls(path, text, [m.group(1) for m in _INDEX_OPT.finditer(text)])
        if (
            PurePosixPath(path).name.endswith(".txt")
            and _REQ_PIN.search(text)
            and "--hash" not in text
        ):
            out.append(
                self.finding(
                    f"{path} pins versions but has no hashes – a tampered package with the same version installs without a warning",
                    title="requirements without hashes",
                    severity=Severity.LOW,
                    path=path,
                    key=f"nohash:{path}",
                    kind="no-hashes",
                )
            )
        return out

    def _pip_conf(self, repo: RepoContext, path: str) -> list[Finding]:
        text = repo.read_text(path, limit_kb=256) or ""
        out = [self._extra_index(path, text, m.group(1)) for m in _PIP_CONF_EXTRA.finditer(text)]
        return out + self._http_urls(path, text, [m.group(1) for m in _PIP_CONF_URL.finditer(text)])

    def _pyproject(self, repo: RepoContext, path: str) -> list[Finding]:
        text = repo.read_text(path, limit_kb=512) or ""
        out: list[Finding] = []
        m = re.search(r"""index-strategy\s*=\s*["'](unsafe-[\w-]+)["']""", text)
        if m:
            out.append(
                self.finding(
                    f"uv: index-strategy = {m.group(1)} – a package with the same name can be taken from the public index instead of the private one",
                    title="Dependency confusion",
                    path=path,
                    line=text[: m.start()].count("\n") + 1,
                    key=f"confusion:{path}:index-strategy",
                    kind="dependency-confusion",
                )
            )
        urls = re.findall(r"""^\s*url\s*=\s*["']([^"']+)["']""", text, re.M)
        return out + self._http_urls(path, text, urls)

    def _extra_index(self, path: str, text: str, url: str) -> Finding:
        return self.finding(
            f"--extra-index-url {_host(url) or url[:60]}: pip picks the higher version from both indexes – a package with the same name on the public PyPI wins over the private one",
            title="Dependency confusion",
            path=path,
            line=_line(text, url),
            key=f"confusion:{path}:{_host(url) or url[:60]}",
            kind="dependency-confusion",
        )

    def _uv_lock(self, repo: RepoContext, path: str) -> list[Finding]:
        text = repo.read_text(path, limit_kb=8192) or ""
        folder = str(PurePosixPath(path).parent)
        prefix = "" if folder == "." else folder + "/"
        trusted = {PYPI_INDEX}
        for config in ("pyproject.toml", "uv.toml"):
            text_cfg = repo.read_text(prefix + config) or ""
            trusted |= _uv_indexes(text_cfg, top_level=config == "uv.toml")
        out: list[Finding] = []
        seen: set[str] = set()
        for url in _UV_REGISTRY.findall(text):
            if url in seen:
                continue
            seen.add(url)
            if _insecure(url):
                out.append(self._http(path, text, url))
            elif _norm_index(url) not in trusted:
                out.append(self._foreign_registry(path, text, url))
        return out

    # ------------------------------------------------------------------ npm
    def _npm_registries(self, repo: RepoContext, out: list[Finding]) -> set[str]:
        """Registry hosts set in `.npmrc` / `.yarnrc(.yml)`; reports `http://` right away."""
        hosts: set[str] = set()
        for path in repo.tracked_files:
            name = PurePosixPath(path).name
            if _skipped(path) or name not in (".npmrc", ".yarnrc", ".yarnrc.yml", "bunfig.toml"):
                continue
            text = repo.read_text(path, limit_kb=128) or ""
            urls = [m.group(2) for m in _NPMRC_REGISTRY.finditer(text)]
            urls += _YARNRC_REGISTRY.findall(text)
            urls += re.findall(r"""registry\s*=\s*["']([^"']+)["']""", text)  # bunfig.toml
            urls += re.findall(r"""^\s*registry\s+["']?(\S+?)["']?\s*$""", text, re.M)  # .yarnrc
            for url in urls:
                hosts.add(_host(url))
                if _insecure(url):
                    out.append(self._http(path, text, url))
        return hosts - {""}

    def _package_lock(self, repo: RepoContext, path: str, hosts: set[str]) -> list[Finding]:
        data = _json(repo.read_text(path, limit_kb=16384))
        foreign: dict[str, list[str]] = {}
        insecure: list[str] = []
        confused: list[str] = []
        no_integrity: list[str] = []
        for name, info in _lock_entries(data):
            resolved = str(info.get("resolved") or "")
            if not resolved.lower().startswith(("http://", "https://")):
                continue  # git, file:, link: – handled by other checks
            try:
                parts = urlsplit(resolved)
                host = (parts.hostname or "").lower()
            except ValueError:
                continue
            if _insecure(resolved):
                insecure.append(name)
            if not info.get("integrity"):
                no_integrity.append(name)
            if host in OFFICIAL_NPM or _git_tarball(host, parts.path):
                continue
            if host in hosts:
                if not name.startswith("@"):
                    confused.append(name)
            else:
                foreign.setdefault(host, []).append(name)
        return self._npm_findings(path, foreign, insecure, confused, no_integrity)

    def _yarn_lock(self, repo: RepoContext, path: str, hosts: set[str]) -> list[Finding]:
        text = repo.read_text(path, limit_kb=16384) or ""
        foreign: dict[str, list[str]] = {}
        insecure: list[str] = []
        no_integrity: list[str] = []
        for url, integrity in yarn_entries(text):
            try:
                parts = urlsplit(url)
                host = (parts.hostname or "").lower()
            except ValueError:
                continue
            name = parts.path.split("/-/", 1)[0].strip("/").replace("%2f", "/")
            if _insecure(url):
                insecure.append(name)
            # older yarn only has a checksum in the URL (`…tgz#sha1`) – that is verified too
            if not integrity and not parts.fragment and url.lower().startswith(("http:", "https:")):
                no_integrity.append(name)
            if host in OFFICIAL_NPM or host in hosts or _git_tarball(host, parts.path):
                continue
            foreign.setdefault(host, []).append(name)
        return self._npm_findings(path, foreign, insecure, [], no_integrity)

    def _npm_findings(
        self,
        path: str,
        foreign: dict[str, list[str]],
        insecure: list[str],
        confused: list[str],
        no_integrity: list[str],
    ) -> list[Finding]:
        out: list[Finding] = []
        for host, names in sorted(foreign.items()):
            out.append(
                self.finding(
                    f"{path} downloads {_packages(names)} from {host}, which is not in .npmrc – tampered lockfile? ({_names(names)})",
                    title="Lockfile outside the registry",
                    path=path,
                    key=f"resolved:{path}:{host}",
                    kind="lockfile-injection",
                    packages=sorted(names),
                )
            )
        if insecure:
            out.append(
                self.finding(
                    f"{path}: packages are downloaded over http:// ({_names(insecure)})",
                    title="Registry over http://",
                    path=path,
                    key=f"http:{path}:resolved",
                    kind="insecure-registry",
                )
            )
        if no_integrity:
            out.append(
                self.finding(
                    f"{path}: integrity is missing ({_packages(no_integrity)}) – the content is not verified on install ({_names(no_integrity)})",
                    title="Lockfile without integrity",
                    path=path,
                    key=f"integrity:{path}",
                    kind="lockfile-injection",
                    packages=sorted(no_integrity),
                )
            )
        if confused:
            out.append(
                self.finding(
                    f"{path}: unscoped packages from a private registry ({_names(confused)}) – the same name on the public npm can take over the installation",
                    title="Dependency confusion",
                    path=path,
                    key=f"confusion:{path}:npm",
                    kind="dependency-confusion",
                    packages=sorted(confused),
                )
            )
        return out

    # ------------------------------------------------------------------ general
    def _http_urls(self, path: str, text: str, urls: list[str]) -> list[Finding]:
        return [self._http(path, text, u) for u in dict.fromkeys(urls) if _insecure(u)]

    def _http(self, path: str, text: str, url: str) -> Finding:
        return self.finding(
            f"registry over http:// ({_host(url)}) – anyone on the way can swap the packages",
            title="Registry over http://",
            path=path,
            line=_line(text, url),
            key=f"http:{path}:{_host(url)}",
            kind="insecure-registry",
        )

    def _foreign_registry(self, path: str, text: str, url: str) -> Finding:
        return self.finding(
            f"{path}: packages from the index {_host(url)}, which pyproject.toml does not list – tampered lockfile?",
            title="Lockfile outside the registry",
            path=path,
            line=_line(text, url),
            key=f"resolved:{path}:{_host(url)}",
            kind="lockfile-injection",
        )

    def _makefile(self, repo: RepoContext, path: str) -> list[Finding]:
        text = repo.read_text(path, limit_kb=512) or ""
        for m in _MAKE_RECIPE.finditer(text):
            if len(m.group(1)) > MAX_LINE:
                continue
            if pipe := pipe_to_shell(m.group(1)):
                return [self._pipe(path, text[: m.start()].count("\n") + 1, pipe)]
        return []

    def _package_scripts(self, repo: RepoContext, path: str) -> list[Finding]:
        text = repo.read_text(path, limit_kb=512)
        scripts = _json(text).get("scripts")
        if not isinstance(scripts, dict):
            return []
        for name, cmd in scripts.items():
            if isinstance(cmd, str) and len(cmd) <= MAX_LINE and (pipe := pipe_to_shell(cmd)):
                return [self._pipe(path, _line(text or "", f'"{name}"'), pipe, script=name)]
        return []

    def _pipe(self, path: str, line: int, cmd: str, script: str = "") -> Finding:
        where = f"script {script}" if script else "recipe"
        return self.finding(
            f"{where} downloads a script and runs it right away ({cmd[:80]})",
            title="curl | sh during the build",
            path=path,
            line=line,
            key=f"pipe:{path}:{script or line}",
            kind="pipe-to-shell",
        )

    def _binaries(self, repo: RepoContext) -> list[Finding]:
        out: list[Finding] = []
        tracked = repo.tracked_set
        for path in repo.tracked_files:
            lower = path.lower()
            if not lower.endswith(BINARY_SUFFIXES) or is_build_wrapper(path, tracked):
                continue
            if TEST_DIRS & {p.lower() for p in PurePosixPath(path).parts[:-1]}:
                continue
            out.append(
                self.finding(
                    f"the repo contains the executable binary {PurePosixPath(path).name} – there is no way to check what it does or where it came from",
                    title="Committed binary",
                    path=path,
                    key=f"binary:{path}",
                    kind="binary",
                )
            )
        return out[:20]


def _line(text: str, needle: str) -> int:
    pos = text.find(needle)
    return text[:pos].count("\n") + 1 if pos >= 0 else 0


def _packages(names: list[str]) -> str:
    return count(len(set(names)), "package", "packages")


def _names(names: list[str]) -> str:
    shown = sorted(set(names))[:6]
    more = len(set(names)) - len(shown)
    return ", ".join(shown) + (f" (+{more})" if more > 0 else "")
