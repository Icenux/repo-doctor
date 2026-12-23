"""Project quality and health: tests, lint, runtime versions, project documents, update
bot and working links in the README. Everything is read from files, nothing is executed."""

from __future__ import annotations

import json
import posixpath
import re
from collections.abc import Iterator
from urllib.parse import unquote

from repo_doctor.checks import task_runners
from repo_doctor.checks.base import Check, RepoContext, register
from repo_doctor.checks.task_runners import TaskResolver
from repo_doctor.ecosystem import Ecosystem
from repo_doctor.eol import runtime_eol, suggested_runtime
from repo_doctor.models import Category, FileChange, Finding, Patch, Severity
from repo_doctor.words import count

SOURCE_MIN = (
    5  # below this number of source files the repo is a script/toy and code checks stay silent
)
MAX_LINKS = 25

_SOURCE_EXT: dict[Ecosystem, tuple[str, ...]] = {
    Ecosystem.PYTHON: (".py",),
    Ecosystem.NODE: (".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx"),
    Ecosystem.RUST: (".rs",),
    Ecosystem.GO: (".go",),
}
_TEST_DIRS = frozenset({"test", "tests", "__tests__", "spec", "specs", "e2e", "testing"})
_TEST_FILE = re.compile(
    r"(^test_.+\.py$|_test\.(py|go)$|^conftest\.py$|\.(test|spec)\.(js|jsx|mjs|cjs|ts|tsx)$"
    r"|_spec\.rb$|Test\.java$)"
)
_VENDORED = frozenset({"node_modules", "vendor", "third_party", ".venv", "venv", "site-packages"})


def _is_test(path: str) -> bool:
    parts = path.split("/")
    return any(p.lower() in _TEST_DIRS for p in parts[:-1]) or bool(_TEST_FILE.search(parts[-1]))


def _is_vendored(path: str) -> bool:
    return any(p in _VENDORED for p in path.split("/")[:-1])


def _sources(repo: RepoContext, eco: Ecosystem) -> list[str]:
    exts = _SOURCE_EXT[eco]
    return [
        f
        for f in repo.tracked_files
        if f.endswith(exts) and not _is_vendored(f) and not _is_test(f)
    ]


def _has_tests(repo: RepoContext) -> bool:
    if any(_is_test(f) and not _is_vendored(f) for f in repo.tracked_files):
        return True
    # Rust often has tests directly in the source files
    for f in repo.tracked_files:
        if f.endswith(".rs"):
            text = repo.read_text(f)
            if text and ("#[test]" in text or "#[cfg(test)]" in text):
                return True
    return False


def _code_ecosystems(repo: RepoContext) -> list[Ecosystem]:
    """Ecosystems with enough source files for code checks to be worthwhile."""
    return [e for e in _SOURCE_EXT if e in repo.ecosystems and len(_sources(repo, e)) >= SOURCE_MIN]


def _text(repo: RepoContext, *names: str) -> str:
    return "\n".join(repo.read_text(n) or "" for n in names if n in repo.tracked_set)


@register
class TestsMissing(Check):
    id = "tests-missing"
    title = "Project without tests"
    severity = Severity.LOW
    category = Category.MAINTENANCE

    def run(self, repo: RepoContext) -> list[Finding]:
        ecos = _code_ecosystems(repo)
        if not ecos or _has_tests(repo):
            return []
        total = sum(len(_sources(repo, e)) for e in ecos)
        return [
            self.finding(
                "There are {files} but no tests (a tests/ directory, test_*.py, *.test.ts…).".format(
                    files=count(total, "source file", "source files")
                ),
                key="tests",
                files=total,
            )
        ]


_CI_FILES = (
    ".github/workflows/",
    ".forgejo/workflows/",
    ".gitea/workflows/",
    ".circleci/",
    ".buildkite/",
)
_CI_NAMES = frozenset(
    {".gitlab-ci.yml", ".travis.yml", ".drone.yml", "azure-pipelines.yml", "jenkinsfile"}
)
_TEST_CMD = re.compile(
    r"\b(pytest|py\.test|tox|nox|unittest|vitest|jest|mocha|ava|playwright test|ctest|rspec|"
    r"phpunit|mvn|gradle|gradlew|npm (run )?test|npm t|yarn (run )?test|pnpm (run )?test|"
    r"bun test|deno test|cargo (test|nextest)|go test|richgo test|gotestsum|node --test|"
    r"make (test|check)|dotnet test)\b",
    re.IGNORECASE,
)
_REUSED = re.compile(r"^\s*(uses:\s*\./|include:|extends:|workflow_call)", re.MULTILINE)


@register
class TestsNotInCi(Check):
    id = "tests-not-in-ci"
    title = "Tests exist but CI does not run them"
    severity = Severity.LOW
    category = Category.MAINTENANCE

    def run(self, repo: RepoContext) -> list[Finding]:
        ci = [
            f
            for f in repo.tracked_files
            if f.lower().startswith(_CI_FILES)
            or f.lower().split("/")[-1] in _CI_NAMES
            or f.lower().startswith(".woodpecker")
        ]
        if not ci or not _has_tests(repo):
            return []
        texts = []
        for path in ci:
            text = repo.read_text(path)
            if text is None or _TEST_CMD.search(text) or _REUSED.search(text):
                return []  # unreadable or composed of other files → no guessing
            texts.append(text)
        # tests run indirectly: `make target`, `npm run script`, `just recipe` (reading files only)
        resolver = TaskResolver(
            repo.tracked_set,
            lambda rel: repo.read_text(rel, limit_kb=task_runners.MAX_KB),
            lambda text: bool(_TEST_CMD.search(text)),
        )
        if any(resolver.runs_tests(text) for text in texts):
            return []
        return [
            self.finding(
                "The repo has tests, but no command in the CI configuration runs them.",
                path=ci[0],
                key="ci-tests",
            )
        ]


_PY_LINT = (
    "ruff.toml",
    ".ruff.toml",
    ".flake8",
    ".pylintrc",
    "pylintrc",
    ".style.yapf",
    ".isort.cfg",
)
_PY_LINT_TEXT = re.compile(
    r"\[tool\.(ruff|black|flake8|pylint|isort|autopep8|yapf)|\[(flake8|pylint)"
)
_NODE_LINT = re.compile(
    r"^(eslint\.config\.(js|mjs|cjs|ts)|\.eslintrc(\..+)?|biome\.jsonc?|\.prettierrc(\..+)?|"
    r"prettier\.config\.(js|mjs|cjs|ts)|deno\.jsonc?|\.oxlintrc\.json)$"
)
_LINT_HOOKS = re.compile(r"\b(ruff|black|flake8|pylint|eslint|prettier|biome)\b")


RUFF_TOML = """\
line-length = 100

[lint]
select = ["E", "F", "W", "I", "B", "UP"]
"""
BIOME_JSON = """\
{
  "formatter": { "enabled": true, "indentStyle": "space" },
  "linter": { "enabled": true, "rules": { "recommended": true } }
}
"""


@register
class LintConfigMissing(Check):
    id = "lint-config-missing"
    title = "Linter or formatter configuration missing"
    severity = Severity.LOW
    category = Category.MAINTENANCE
    fixable = True

    def fix(self, repo: RepoContext, findings: list[Finding]) -> Patch | None:
        """Configuration without dependencies in the repo: `ruff.toml` (Python) and `biome.json` (Node) –
        both tools have built-in default rules, the file imports nothing."""
        keys = {f.key for f in findings}
        changes = []
        if "python" in keys:
            changes.append(
                FileChange(
                    path="ruff.toml",
                    action="create",
                    content=RUFF_TOML,
                    old=repo.read_text("ruff.toml"),
                )
            )
        if "node" in keys:
            changes.append(
                FileChange(
                    path="biome.json",
                    action="create",
                    content=BIOME_JSON,
                    old=repo.read_text("biome.json"),
                )
            )
        if not changes:
            return None
        return Patch(
            check_id=self.id,
            title="Linter and formatter configuration",
            summary=", ".join(c.path for c in changes),
            changes=changes,
            notes=[
                "Run the tool as ruff check / ruff format (Python) and biome check (Node); add it to CI or pre-commit the way the project does things."
            ],
        )

    def run(self, repo: RepoContext) -> list[Finding]:
        findings: list[Finding] = []
        ecos = _code_ecosystems(repo)
        names = {f.split("/")[-1] for f in repo.tracked_files if f.count("/") <= 1}
        hooks = bool(_LINT_HOOKS.search(_text(repo, ".pre-commit-config.yaml")))
        if Ecosystem.PYTHON in ecos and not (
            hooks
            or names.intersection(_PY_LINT)
            or _PY_LINT_TEXT.search(_text(repo, "pyproject.toml", "setup.cfg", "tox.ini"))
        ):
            findings.append(
                self.finding(
                    "Python project without a linter or formatter configuration (ruff, flake8, black…).",
                    key="python",
                )
            )
        if Ecosystem.NODE in ecos and not (
            hooks
            or any(_NODE_LINT.match(n) for n in names)
            or re.search(r'"(eslintConfig|prettier|biome)"', _text(repo, "package.json"))
        ):
            findings.append(
                self.finding(
                    "Node project without a linter or formatter configuration (eslint, prettier, biome).",
                    key="node",
                )
            )
        return findings


_PY_PIN_FILES = frozenset({".python-version", "runtime.txt", ".tool-versions", "mise.toml"})
_NODE_PIN_FILES = frozenset({".nvmrc", ".node-version", ".tool-versions", "mise.toml"})


_FROM_RUNTIME = {
    "python": re.compile(
        r"^\s*FROM\s+(?:--\S+\s+)*(?:docker\.io/)?(?:library/)?python:(\d+\.\d+)", re.I | re.M
    ),
    "node": re.compile(
        r"^\s*FROM\s+(?:--\S+\s+)*(?:docker\.io/)?(?:library/)?node:(\d+)\b", re.I | re.M
    ),
}


def _runtime_hint(repo: RepoContext, kind: str) -> str | None:
    """Language version the project already uses in its Dockerfile (e.g. `FROM python:3.12-slim`)."""
    for path in repo.tracked_files:
        if path.rsplit("/", 1)[-1].lower().startswith("dockerfile"):
            m = _FROM_RUNTIME[kind].search(repo.read_text(path) or "")
            if m:
                return m.group(1)
    return None


@register
class RuntimeUnpinned(Check):
    id = "runtime-unpinned"
    title = "Language version not pinned"
    severity = Severity.LOW
    category = Category.MAINTENANCE
    fixable = True  # only a missing pin; an unsupported (EOL) version is a manual step

    def fix(self, repo: RepoContext, findings: list[Finding]) -> Patch | None:
        """`.python-version` / `.nvmrc` with the version from the Dockerfile, otherwise the recommended series."""
        today = repo.now.date()
        changes = []
        parts = []
        for kind, path in (("python", ".python-version"), ("node", ".nvmrc")):
            if not any(f.key == kind for f in findings):
                continue
            version = _runtime_hint(repo, kind) or suggested_runtime(kind, today)
            if not version:
                continue
            changes.append(
                FileChange(
                    path=path, action="create", content=version + "\n", old=repo.read_text(path)
                )
            )
            parts.append(f"{path}: {version}")
        if not changes:
            return None
        return Patch(
            check_id=self.id,
            title="Pin the language version",
            summary=", ".join(parts),
            changes=changes,
            notes=[
                "Check that the version matches the one you develop and test the project on (the version from the Dockerfile, otherwise the newest supported series out for at least a year, LTS for Node)."
            ],
        )

    def run(self, repo: RepoContext) -> list[Finding]:
        findings: list[Finding] = []
        ecos = _code_ecosystems(repo)
        top = {f for f in repo.tracked_files if "/" not in f}
        if Ecosystem.PYTHON in ecos and not (
            top & _PY_PIN_FILES
            or re.search(
                r"requires-python|python_requires|python_version",
                _text(repo, "pyproject.toml", "setup.cfg", "setup.py", "Pipfile"),
            )
        ):
            findings.append(
                self.finding(
                    "No supported Python version is declared (requires-python, .python-version or .tool-versions).",
                    key="python",
                    fixable=True,
                )
            )
        if Ecosystem.NODE in ecos and not (
            top & _NODE_PIN_FILES or re.search(r'"(engines|volta)"', _text(repo, "package.json"))
        ):
            findings.append(
                self.finding(
                    "No Node.js version is declared (engines in package.json, .nvmrc or .tool-versions).",
                    key="node",
                    fixable=True,
                )
            )
        findings += self._eol(repo)
        return findings

    def _eol(self, repo: RepoContext) -> list[Finding]:
        """A pinned language version that is no longer supported (bundled table, no network)."""
        out: list[Finding] = []
        today = repo.now.date()
        for kind, label in (("python", "Python"), ("node", "Node.js")):
            for path, version in _runtime_pins(repo, kind):
                hit = runtime_eol(kind, version, today)
                if hit is None:
                    continue
                out.append(
                    self.finding(
                        f"{path} pins {label} {hit[0]}, which has not received security fixes since {hit[1].isoformat()}.",
                        title="Unsupported language version",
                        severity=Severity.MEDIUM,
                        path=path,
                        key=f"{kind}-eol:{path}",
                        fixable=False,
                        series=hit[0],
                    )
                )
                break  # one pinned version per language is enough
        return out


_PIN_LINE = {
    "python": re.compile(r"^\s*python\s+([0-9][^\s]*)", re.M),
    "node": re.compile(r"^\s*(?:nodejs|node)\s+v?([0-9][^\s]*)", re.M),
}
_MISE = {
    "python": re.compile(r"""^\s*python\s*=\s*["']([0-9][^"']*)["']""", re.M),
    "node": re.compile(r"""^\s*node\s*=\s*["']v?([0-9][^"']*)["']""", re.M),
}
# engines.node only with a single series (`16`, `16.x`, `^16.2`, `~16`), `>=` ranges are not rated
_ENGINES_NODE = re.compile(r"^[\^~]?v?(\d+)(?:\.(?:x|\d+))*(?:\.x)?$")


def _runtime_pins(repo: RepoContext, kind: str) -> Iterator[tuple[str, str]]:
    """(file, version) of pinned language versions in the repo root."""

    def first(path: str) -> str:
        lines = (repo.read_text(path) or "").strip().splitlines()
        return lines[0].strip() if lines else ""

    if kind == "python":
        for path in (".python-version",):
            if path in repo.tracked_set and (v := first(path)):
                yield path, v
        if "runtime.txt" in repo.tracked_set:
            m = re.match(r"python-(\d[\d.]*)", first("runtime.txt"))
            if m:
                yield "runtime.txt", m.group(1)
        if "Pipfile" in repo.tracked_set:
            m = re.search(r"""python_version\s*=\s*["'](\d[\d.]*)["']""", _text(repo, "Pipfile"))
            if m:
                yield "Pipfile", m.group(1)
    else:
        for path in (".nvmrc", ".node-version"):
            if path in repo.tracked_set and (v := first(path)):
                yield path, v
        engines = re.search(
            r'"engines"\s*:\s*\{[^}]*"node"\s*:\s*"([^"]+)"', _text(repo, "package.json")
        )
        if engines and _ENGINES_NODE.match(engines.group(1).strip()):
            yield "package.json", engines.group(1).strip().lstrip("^~")
    if ".tool-versions" in repo.tracked_set and (
        m := _PIN_LINE[kind].search(_text(repo, ".tool-versions"))
    ):
        yield ".tool-versions", m.group(1)
    if "mise.toml" in repo.tracked_set and (m := _MISE[kind].search(_text(repo, "mise.toml"))):
        yield "mise.toml", m.group(1)


def _has_file(repo: RepoContext, prefixes: tuple[str, ...], dirs: tuple[str, ...]) -> bool:
    for f in repo.tracked_files:
        parts = f.split("/")
        if len(parts) == 1 and parts[0].lower().startswith(prefixes):
            return True
        if len(parts) == 2 and parts[0] in dirs and parts[1].lower().startswith(prefixes):
            return True
    return False


@register
class ProjectDocsMissing(Check):
    id = "project-docs-missing"
    title = "Project documents missing"
    severity = Severity.LOW
    category = Category.MAINTENANCE

    def run(self, repo: RepoContext) -> list[Finding]:
        findings: list[Finding] = []
        dirs = (".github", "docs", ".gitlab")
        tag = repo.git.last_tag() if repo.head else None
        if tag and not _has_file(
            repo, ("changelog", "changes", "history", "news", "releases"), dirs
        ):
            findings.append(
                self.finding(
                    f"The repo has tags (latest {tag[0]}) but no CHANGELOG or release notes.",
                    key="changelog",
                )
            )
        if repo.visibility == "public" and not _has_file(repo, ("security",), dirs):
            findings.append(
                self.finding(
                    "Public repo without SECURITY.md: people who find a vulnerability do not know where to report it.",
                    key="security",
                )
            )
        authors = repo.git.authors() if repo.head else []
        if len(authors) >= 3 and not _has_file(repo, ("contributing",), dirs):
            findings.append(
                self.finding(
                    "{people} contribute to the repo, but there is no CONTRIBUTING.".format(
                        people=count(len(authors), "person", "people")
                    ),
                    key="contributing",
                )
            )
        return findings


_BOT_FILES = frozenset(
    {
        ".github/dependabot.yml",
        ".github/dependabot.yaml",
        "renovate.json",
        "renovate.json5",
        ".renovaterc",
        ".renovaterc.json",
        ".github/renovate.json",
        ".github/renovate.json5",
        ".gitlab/renovate.json",
    }
)
_MANIFESTS = re.compile(
    r"(^|/)(pyproject\.toml|requirements[^/]*\.txt|Pipfile|package\.json|Cargo\.toml|go\.mod|"
    r"Dockerfile|composer\.json|Gemfile|pom\.xml|build\.gradle(\.kts)?|libs\.versions\.toml|"
    r"[^/]+\.csproj|packages\.lock\.json|pubspec\.yaml)$"
)


_DEPENDABOT_ECOSYSTEMS = (
    (re.compile(r"(^|/)uv\.lock$"), "uv"),
    (re.compile(r"(^|/)(pyproject\.toml|requirements[^/]*\.txt|Pipfile|setup\.py)$"), "pip"),
    (re.compile(r"(^|/)package\.json$"), "npm"),
    (re.compile(r"(^|/)Cargo\.toml$"), "cargo"),
    (re.compile(r"(^|/)go\.mod$"), "gomod"),
    (re.compile(r"(^|/)Dockerfile$"), "docker"),
    (re.compile(r"(^|/)composer\.json$"), "composer"),
    (re.compile(r"(^|/)Gemfile$"), "bundler"),
    (re.compile(r"(^|/)pom\.xml$"), "maven"),
    (re.compile(r"(^|/)build\.gradle(\.kts)?$"), "gradle"),
    (re.compile(r"(^|/)[^/]+\.csproj$"), "nuget"),
    (re.compile(r"(^|/)pubspec\.yaml$"), "pub"),
)
MAX_BOT_DIRS = (
    10  # more directories with manifests: only the root and the shallowest, the rest by hand
)
RENOVATE_JSON = """\
{
  "$schema": "https://docs.renovatebot.com/renovate-schema.json",
  "extends": ["config:recommended"]
}
"""


def dependabot_yaml(tracked: list[str]) -> str:
    """`.github/dependabot.yml` for the manifests in the repo (weekly, GitHub Actions too)."""
    entries: list[tuple[str, str]] = []
    for path in sorted(tracked, key=lambda p: (p.count("/"), p)):
        if _is_vendored(path) or "/node_modules/" in f"/{path}":
            continue
        if any(ord(ch) < 0x20 or ch == "\x7f" for ch in path):
            continue  # a name from someone else's repo is not put into YAML unless it can be written safely
        for pattern, eco in _DEPENDABOT_ECOSYSTEMS:
            if pattern.search(path):
                folder = "/" + path.rsplit("/", 1)[0] if "/" in path else "/"
                pair = (eco, folder)
                if pair not in entries and len(entries) < MAX_BOT_DIRS:
                    entries.append(pair)
                break
    entries = [(e, d) for e, d in entries if not (e == "pip" and ("uv", d) in entries)]
    if any(p.startswith(".github/workflows/") for p in tracked):
        entries.append(("github-actions", "/"))
    lines = ["# repo-doctor: weekly dependency updates", "version: 2", "updates:"]
    for eco, folder in entries:
        lines += [
            f"  - package-ecosystem: {json.dumps(eco)}",
            # A JSON string is a valid quoted YAML scalar: `"`, `\\` or `#` from the directory
            # name inject nothing
            f"    directory: {json.dumps(folder, ensure_ascii=False)}",
            "    schedule:",
            '      interval: "weekly"',
        ]
    return "\n".join(lines) + "\n"


@register
class DependencyBotMissing(Check):
    id = "dependency-bot-missing"
    title = "No automated dependency updates"
    severity = Severity.LOW
    category = Category.MAINTENANCE
    fixable = True

    def fix(self, repo: RepoContext, findings: list[Finding]) -> Patch | None:
        """Dependabot for repos on GitHub, Renovate elsewhere (Forgejo, GitLab, own server)."""
        if not findings:
            return None
        github = any("github.com" in url for url in repo.git.remotes().values())
        if github:
            path, content = ".github/dependabot.yml", dependabot_yaml(repo.tracked_files)
            note = "GitHub turns Dependabot on by itself once the file reaches the default branch."
        else:
            path, content = "renovate.json", RENOVATE_JSON
            note = "Renovate has to run on the host (the Renovate app, a Forgejo/GitLab runner or your own instance) – the file only sets the rules."
        return Patch(
            check_id=self.id,
            title="Automatic dependency updates",
            summary=path,
            changes=[
                FileChange(path=path, action="create", content=content, old=repo.read_text(path))
            ],
            notes=[note],
        )

    def run(self, repo: RepoContext) -> list[Finding]:
        if not repo.git.remotes():
            return []
        tracked = repo.tracked_set
        if tracked & _BOT_FILES or not any(_MANIFESTS.search(f) for f in tracked):
            return []
        if re.search(r'"renovate"', _text(repo, "package.json")):
            return []
        return [
            self.finding(
                "The repo has dependencies but neither Dependabot nor Renovate, so updates and security fixes depend on a human remembering.",
                key="bot",
            )
        ]


# The README is foreign input: everything is limited (label, target, line, file length, link count),
# so that no pattern can go through the whole file again for every bracket.
README_MAX_KB = 256
README_MAX_LINE = 1000
README_MAX_CANDIDATES = 500
_MD_LINK = re.compile(r'!?\[[^\]\n]{0,500}\]\(\s*<?([^)\s>]{1,2048})>?(?:\s+"[^"\n]{0,500}")?\s*\)')
_SCHEME = re.compile(r"^([a-zA-Z][a-zA-Z0-9+.-]*:|//|#)")


@register
class ReadmeLinksBroken(Check):
    id = "readme-links-broken"
    title = "Broken links in README"
    severity = Severity.LOW
    category = Category.MAINTENANCE

    def run(self, repo: RepoContext) -> list[Finding]:
        readmes = [
            f
            for f in repo.tracked_files
            if "/" not in f
            and f.lower().startswith("readme")
            and f.lower().endswith((".md", ".markdown"))
        ]
        findings: list[Finding] = []
        for readme in readmes:
            text = repo.read_text(readme, limit_kb=README_MAX_KB)
            if not text:
                continue
            seen: set[str] = set()
            for raw in self._links(text):
                if len(seen) >= README_MAX_CANDIDATES:
                    break
                target = self._local_target(raw)
                if target is None or target in seen:
                    continue
                seen.add(target)
                if not self._exists(repo, target):
                    findings.append(
                        self.finding(
                            f'The link to "{target[:200]}" leads to a file that is not in the repo.',
                            path=readme,
                            key=f"link:{readme}:{target}",
                        )
                    )
                    if len(findings) >= MAX_LINKS:
                        return findings
        return findings

    @staticmethod
    def _links(text: str) -> Iterator[str]:
        """Link targets by line, outside code blocks (``` and ~~~); each line is processed only once."""
        fence: str | None = None
        for line in text.splitlines():
            marker = line.lstrip()[:3]
            if marker in ("```", "~~~"):
                fence = marker if fence is None else (None if marker == fence else fence)
                continue
            if fence is None and len(line) <= README_MAX_LINE:
                yield from _MD_LINK.findall(line)

    @staticmethod
    def _local_target(raw: str) -> str | None:
        """Path inside the repo from a link; `None` for URLs, anchors, absolute and outward paths."""
        if _SCHEME.match(raw) or "\\" in raw:
            return None
        path = unquote(raw.split("#", 1)[0].split("?", 1)[0])
        if not path or "\0" in path:
            return None
        target = (
            posixpath.normpath(path.lstrip("/"))
            if path.startswith("/")
            else posixpath.normpath(path)
        )
        if target == ".." or target.startswith("../") or target == ".":
            return None
        return target

    @staticmethod
    def _exists(repo: RepoContext, target: str) -> bool:
        """Existence by the file list (tracked and untracked non-ignored), without the disk:
        the link target is text from a foreign README and readers on the hosting see only what is in git."""
        files = repo.all_files
        if target in repo.all_files_set:
            return True
        prefix = target.rstrip("/") + "/"
        return any(f.startswith(prefix) for f in files)
