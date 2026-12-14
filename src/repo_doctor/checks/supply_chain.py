"""Dodavatelský řetězec (`supply-chain`): cesty, kudy se do projektu dostane cizí kód.

Dependency confusion (`--extra-index-url`, neskopované balíčky z privátního registru), podvržený
lockfile (`resolved` mimo registr, chybějící `integrity`), registr přes `http://`, `requirements`
bez hashů, commitnuté spustitelné binárky a `curl | sh` v Makefile a `package.json`.
Soubory se jen čtou (text, JSON, TOML), nic se nespouští ani nestahuje.
"""

from __future__ import annotations

import json
import re
from pathlib import PurePosixPath
from typing import Any
from urllib.parse import urlsplit

from repo_doctor.checks.base import Check, RepoContext, register
from repo_doctor.checks.ci_security import PIPE_TO_SHELL
from repo_doctor.czech import count
from repo_doctor.i18n import N_, _
from repo_doctor.models import Category, Finding, Severity

MAX_FINDINGS = 50
MAX_DEPTH = 3
SKIP_DIRS = frozenset(
    {"fixtures", "testdata", "__fixtures__", "test-data", "node_modules", "vendor", "third_party"}
)
OFFICIAL_NPM = frozenset({"registry.npmjs.org", "registry.yarnpkg.com"})
# tarbally z git hostingu – závislost z gitu, ne z registru (řeší ji `deps-unpinned`)
GIT_TARBALL_HOSTS = frozenset({"codeload.github.com", "github.com", "gitlab.com", "bitbucket.org"})
LOCAL_HOSTS = frozenset({"localhost", "127.0.0.1", "::1"})
BINARY_SUFFIXES = (".jar", ".war", ".so", ".dll", ".exe", ".dylib", ".msi")
# běžné a ověřitelné wrappery (Gradle wrapper validation, Maven wrapper)
BINARY_ALLOWED = frozenset({"gradle/wrapper/gradle-wrapper.jar", ".mvn/wrapper/maven-wrapper.jar"})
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
_MAKE_RECIPE = re.compile(r"^\t(.+)$", re.M)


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


def _json(text: str | None) -> dict[str, Any]:
    try:
        data = json.loads(text) if text else None
    except (ValueError, RecursionError):
        return {}
    return data if isinstance(data, dict) else {}


def _is_requirements(name: str) -> bool:
    return name.startswith("requirements") and name.endswith((".txt", ".in"))


@register
class SupplyChain(Check):
    id = "supply-chain"
    title = N_("Rizika dodavatelského řetězce")
    severity = Severity.MEDIUM
    category = Category.SECURITY

    def run(self, repo: RepoContext) -> list[Finding]:
        findings: list[Finding] = []
        npm_hosts = self._npm_registries(repo, findings)
        for path in repo.tracked_files:
            if _skipped(path):
                continue
            name = PurePosixPath(path).name
            if _is_requirements(name):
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
                    _(
                        "{path} připíná verze, ale bez hashů – podvržený balíček se stejnou verzí se nainstaluje bez varování"
                    ).format(path=path),
                    title=_("requirements bez hashů"),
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
                    _(
                        "uv: index-strategy = {value} – balíček se stejným názvem se může vzít z veřejného indexu místo privátního"
                    ).format(value=m.group(1)),
                    title=_("Dependency confusion"),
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
            _(
                "--extra-index-url {host}: pip vybírá z obou indexů vyšší verzi – stejnojmenný balíček z veřejného PyPI přebije privátní"
            ).format(host=_host(url) or url[:60]),
            title=_("Dependency confusion"),
            path=path,
            line=_line(text, url),
            key=f"confusion:{path}:{_host(url) or url[:60]}",
            kind="dependency-confusion",
        )

    def _uv_lock(self, repo: RepoContext, path: str) -> list[Finding]:
        text = repo.read_text(path, limit_kb=8192) or ""
        folder = str(PurePosixPath(path).parent)
        manifest = repo.read_text(("" if folder == "." else folder + "/") + "pyproject.toml") or ""
        out: list[Finding] = []
        seen: set[str] = set()
        for url in _UV_REGISTRY.findall(text):
            if url in seen:
                continue
            seen.add(url)
            if _insecure(url):
                out.append(self._http(path, text, url))
            elif _host(url) not in ("pypi.org", "") and url.rstrip("/") not in manifest:
                out.append(self._foreign_registry(path, text, url))
        return out

    # ------------------------------------------------------------------ npm
    def _npm_registries(self, repo: RepoContext, out: list[Finding]) -> set[str]:
        """Hosty registrů nastavené v `.npmrc` / `.yarnrc(.yml)`; `http://` rovnou nahlásí."""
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
        packages = data.get("packages")
        if not isinstance(packages, dict):
            return []
        foreign: dict[str, list[str]] = {}
        insecure: list[str] = []
        confused: list[str] = []
        no_integrity: list[str] = []
        for key, info in packages.items():
            if not key or "node_modules/" not in key or not isinstance(info, dict):
                continue
            resolved = str(info.get("resolved") or "")
            if not resolved.lower().startswith(("http://", "https://")):
                continue  # git, file:, link: – řeší jiné kontroly
            name = str(info.get("name") or key.rsplit("node_modules/", 1)[1])
            host = _host(resolved)
            if host in GIT_TARBALL_HOSTS:
                continue
            if _insecure(resolved):
                insecure.append(name)
            if not info.get("integrity"):
                no_integrity.append(name)
            if host in OFFICIAL_NPM:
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
        for url in _YARN_RESOLVED.findall(text):
            host = _host(url)
            name = urlsplit(url).path.split("/-/", 1)[0].strip("/").replace("%2f", "/")
            if host in GIT_TARBALL_HOSTS:
                continue
            if _insecure(url):
                insecure.append(name)
            if host not in OFFICIAL_NPM and host not in hosts:
                foreign.setdefault(host, []).append(name)
        return self._npm_findings(path, foreign, insecure, [], [])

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
                    _(
                        "{path} stahuje {packages} z {host}, který není v .npmrc – podvržený lockfile? ({names})"
                    ).format(path=path, packages=_packages(names), host=host, names=_names(names)),
                    title=_("Lockfile mimo registr"),
                    path=path,
                    key=f"resolved:{path}:{host}",
                    kind="lockfile-injection",
                    packages=sorted(names),
                )
            )
        if insecure:
            out.append(
                self.finding(
                    _("{path}: balíčky se stahují přes http:// ({names})").format(
                        path=path, names=_names(insecure)
                    ),
                    title=_("Registr přes http://"),
                    path=path,
                    key=f"http:{path}:resolved",
                    kind="insecure-registry",
                )
            )
        if no_integrity:
            out.append(
                self.finding(
                    _(
                        "{path}: chybí integrity ({packages}) – obsah se při instalaci neověří ({names})"
                    ).format(
                        path=path, packages=_packages(no_integrity), names=_names(no_integrity)
                    ),
                    title=_("Lockfile bez integrity"),
                    path=path,
                    key=f"integrity:{path}",
                    kind="lockfile-injection",
                    packages=sorted(no_integrity),
                )
            )
        if confused:
            out.append(
                self.finding(
                    _(
                        "{path}: neskopované balíčky z privátního registru ({names}) – stejný název na veřejném npm může instalaci přebrat"
                    ).format(path=path, names=_names(confused)),
                    title=_("Dependency confusion"),
                    path=path,
                    key=f"confusion:{path}:npm",
                    kind="dependency-confusion",
                    packages=sorted(confused),
                )
            )
        return out

    # ------------------------------------------------------------------ obecné
    def _http_urls(self, path: str, text: str, urls: list[str]) -> list[Finding]:
        return [self._http(path, text, u) for u in dict.fromkeys(urls) if _insecure(u)]

    def _http(self, path: str, text: str, url: str) -> Finding:
        return self.finding(
            _("registr přes http:// ({host}) – balíčky může cestou kdokoli podvrhnout").format(
                host=_host(url)
            ),
            title=_("Registr přes http://"),
            path=path,
            line=_line(text, url),
            key=f"http:{path}:{_host(url)}",
            kind="insecure-registry",
        )

    def _foreign_registry(self, path: str, text: str, url: str) -> Finding:
        return self.finding(
            _(
                "{path}: balíčky z indexu {host}, který pyproject.toml neuvádí – podvržený lockfile?"
            ).format(path=path, host=_host(url)),
            title=_("Lockfile mimo registr"),
            path=path,
            line=_line(text, url),
            key=f"resolved:{path}:{_host(url)}",
            kind="lockfile-injection",
        )

    def _makefile(self, repo: RepoContext, path: str) -> list[Finding]:
        text = repo.read_text(path, limit_kb=512) or ""
        for m in _MAKE_RECIPE.finditer(text):
            if pipe := PIPE_TO_SHELL.search(m.group(1)):
                return [self._pipe(path, text[: m.start()].count("\n") + 1, pipe.group(0))]
        return []

    def _package_scripts(self, repo: RepoContext, path: str) -> list[Finding]:
        text = repo.read_text(path, limit_kb=512)
        scripts = _json(text).get("scripts")
        if not isinstance(scripts, dict):
            return []
        for name, cmd in scripts.items():
            if isinstance(cmd, str) and (pipe := PIPE_TO_SHELL.search(cmd)):
                return [
                    self._pipe(path, _line(text or "", f'"{name}"'), pipe.group(0), script=name)
                ]
        return []

    def _pipe(self, path: str, line: int, cmd: str, script: str = "") -> Finding:
        where = _("skript {name}").format(name=script) if script else _("recept")
        return self.finding(
            _("{where} stahuje skript a rovnou ho spouští ({cmd})").format(
                where=where, cmd=cmd[:80]
            ),
            title=_("curl | sh při sestavení"),
            path=path,
            line=line,
            key=f"pipe:{path}:{script or line}",
            kind="pipe-to-shell",
        )

    def _binaries(self, repo: RepoContext) -> list[Finding]:
        out: list[Finding] = []
        for path in repo.tracked_files:
            lower = path.lower()
            if not lower.endswith(BINARY_SUFFIXES) or path in BINARY_ALLOWED:
                continue
            if TEST_DIRS & {p.lower() for p in PurePosixPath(path).parts[:-1]}:
                continue
            out.append(
                self.finding(
                    _(
                        "v repu je spustitelná binárka {name} – nejde zkontrolovat, co dělá, ani odkud je"
                    ).format(name=PurePosixPath(path).name),
                    title=_("Commitnutá binárka"),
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
    return count(len(set(names)), _("balíček"), _("balíčky"), _("balíčků"))


def _names(names: list[str]) -> str:
    shown = sorted(set(names))[:6]
    more = len(set(names)) - len(shown)
    return ", ".join(shown) + (f" (+{more})" if more > 0 else "")
