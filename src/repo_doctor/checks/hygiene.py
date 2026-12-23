"""Repository hygiene: README, license, CI, pre-commit, .gitignore, large files."""

from __future__ import annotations

import re
from pathlib import PurePosixPath

from repo_doctor import templates
from repo_doctor.checks.base import Check, RepoContext, register
from repo_doctor.ecosystem import Ecosystem
from repo_doctor.gitwrap import GitTimeout
from repo_doctor.models import (
    Category,
    FileChange,
    Finding,
    Patch,
    Severity,
    last_top_level_key,
)


def _create(repo: RepoContext, path: str, content: str) -> FileChange:
    return FileChange(path=path, action="create", content=content, old=repo.read_text(path))


def _precommit_change(repo: RepoContext, content: str) -> FileChange:
    """Create `.pre-commit-config.yaml`. If prepush-guard created it earlier in the same fix,
    the template's `repos:` entries are appended (#192); a custom template without `repos:` at
    the end is not."""
    change = _create(repo, ".pre-commit-config.yaml", content)
    _head, sep, items = content.partition("\nrepos:\n")
    if not sep and content.startswith("repos:\n"):
        sep, items = "repos:\n", content[len("repos:\n") :]
    if sep and last_top_level_key(content) == "repos":
        change.extend, change.extend_after_key = items, "repos"
    return change


def _primary_ecosystem(repo: RepoContext) -> Ecosystem | None:
    for eco in (Ecosystem.PYTHON, Ecosystem.NODE, Ecosystem.RUST, Ecosystem.GO):
        if eco in repo.ecosystems:
            return eco
    return None


def _top_level_names(repo: RepoContext) -> set[str]:
    return {f.split("/", 1)[0].lower() for f in repo.all_files}


@register
class ReadmeMissing(Check):
    id = "readme-missing"
    title = "No README"
    severity = Severity.LOW
    category = Category.MAINTENANCE
    fixable = True

    def run(self, repo: RepoContext) -> list[Finding]:
        names = _top_level_names(repo)
        if any(n.startswith("readme") for n in names):
            return []
        return [self.finding("There is no README in the repository root.", key="readme")]

    def fix(self, repo: RepoContext, findings: list[Finding]) -> Patch | None:
        eco = _primary_ecosystem(repo)
        top = {f for f in repo.all_files if "/" not in f}
        install = templates.install_command(eco, top)
        content = templates.render(
            "README.md",
            templates.README,
            repo.config.templates_dir,
            name=repo.name,
            install=install,
            ecosystem=str(eco or ""),
        )
        return Patch(
            check_id=self.id,
            title="README skeleton",
            summary=f"README.md for {repo.name}",
            changes=[_create(repo, "README.md", content)],
        )


@register
class LicenseMissing(Check):
    id = "license-missing"
    title = "No license"
    severity = Severity.LOW
    category = Category.MAINTENANCE
    fixable = True

    def run(self, repo: RepoContext) -> list[Finding]:
        names = _top_level_names(repo)
        if any(n.startswith(("license", "licence", "copying", "unlicense")) for n in names):
            return []
        return [
            self.finding("There is no LICENSE (or COPYING) in the repository root.", key="license")
        ]

    def fix(self, repo: RepoContext, findings: list[Finding]) -> Patch | None:
        lic = repo.config.license
        author = repo.git.config_get("user.name") or "Autor"
        year = str(repo.now.year)
        content = templates.render(
            f"LICENSE-{lic}",
            templates.LICENSES[lic],
            repo.config.templates_dir,
            year=year,
            author=author,
        )
        return Patch(
            check_id=self.id,
            title=f"Licence {lic}",
            summary=f"{lic} · {year} · {author}",
            changes=[_create(repo, "LICENSE", content)],
        )


@register
class CiMissing(Check):
    id = "ci-missing"
    title = "No CI"
    severity = Severity.LOW
    category = Category.MAINTENANCE
    fixable = True

    def run(self, repo: RepoContext) -> list[Finding]:
        ci_prefixes = (
            ".github/workflows/",
            ".forgejo/workflows/",
            ".gitea/workflows/",
            ".woodpecker",
            ".circleci/",
            ".buildkite/",
        )
        ci_files = {
            ".gitlab-ci.yml",
            ".travis.yml",
            "jenkinsfile",
            ".drone.yml",
            "azure-pipelines.yml",
            ".woodpecker.yml",
        }
        for f in repo.all_files:
            if f.startswith(ci_prefixes) or f.lower() in ci_files:
                return []
        return [
            self.finding(
                "No CI configuration found (.github/workflows, .gitlab-ci.yml, .forgejo/workflows…).",
                key="ci",
            )
        ]

    def fix(self, repo: RepoContext, findings: list[Finding]) -> Patch | None:
        eco = _primary_ecosystem(repo)
        key = str(eco) if eco else "generic"
        content = templates.render(f"ci-{key}.yml", templates.CI[key], repo.config.templates_dir)
        return Patch(
            check_id=self.id,
            title="GitHub Actions CI",
            summary=f"lint + tests ({key})",
            changes=[_create(repo, ".github/workflows/ci.yml", content)],
        )


@register
class PrecommitMissing(Check):
    id = "precommit-missing"
    title = "No pre-commit"
    severity = Severity.LOW
    category = Category.MAINTENANCE
    fixable = True

    def run(self, repo: RepoContext) -> list[Finding]:
        if (
            ".pre-commit-config.yaml" in repo.all_files
            or ".pre-commit-config.yml" in repo.all_files
        ):
            return []
        return [
            self.finding(
                "No .pre-commit-config.yaml (secret and format checks before each commit).",
                key="precommit",
            )
        ]

    def fix(self, repo: RepoContext, findings: list[Finding]) -> Patch | None:
        default = templates.PRECOMMIT_BASE
        extras = ["gitleaks", "trailing whitespace", "large files"]
        if Ecosystem.PYTHON in repo.ecosystems:
            default += templates.PRECOMMIT_PYTHON
            extras.append("ruff")
        if Ecosystem.NODE in repo.ecosystems:
            default += templates.PRECOMMIT_NODE
            extras.append("eslint")
        content = templates.render("pre-commit-config.yaml", default, repo.config.templates_dir)
        return Patch(
            check_id=self.id,
            title="Basic pre-commit",
            summary=", ".join(extras),
            changes=[_precommit_change(repo, content)],
            notes=["After checking out the branch, run `pre-commit install`."],
        )


# .gitignore entries per ecosystem: (line for .gitignore, representative path for check-ignore)
COMMON_IGNORES: list[tuple[str, str]] = [(".env", ".env"), (".env.*", ".env.local")]
ECOSYSTEM_IGNORES: dict[Ecosystem, list[tuple[str, str]]] = {
    Ecosystem.PYTHON: [
        ("__pycache__/", "pkg/__pycache__/mod.cpython-312.pyc"),
        (".venv/", ".venv/bin/python"),
        ("dist/", "dist/pkg.whl"),
    ],
    Ecosystem.NODE: [("node_modules/", "node_modules/pkg/index.js"), ("dist/", "dist/bundle.js")],
    Ecosystem.RUST: [("target/", "target/debug/app")],
    Ecosystem.GO: [("*.test", "pkg.test")],
}


def _env_template(path: str) -> bool:
    return PurePosixPath(path).name.endswith((".example", ".sample", ".template", ".dist"))


def _builds_python_package(repo: RepoContext) -> bool:
    """`dist/` only makes sense for a package (build-system in pyproject.toml or setup.py)."""
    if repo.exists("setup.py"):
        return True
    text = repo.read_text("pyproject.toml") or ""
    return "[build-system]" in text


def required_ignores(repo: RepoContext) -> list[tuple[str, str]]:
    result = list(COMMON_IGNORES)
    for eco in sorted(repo.ecosystems):
        for item in ECOSYSTEM_IGNORES.get(eco, []):
            if eco == Ecosystem.PYTHON and item[0] == "dist/" and not _builds_python_package(repo):
                continue  # a script or app without a package does not create dist/ (#197)
            if item[0] not in {r[0] for r in result}:
                result.append(item)
    return result


def missing_ignores(repo: RepoContext) -> list[str]:
    required = required_ignores(repo)
    ignored = repo.git.check_ignore([probe for _entry, probe in required])
    return [entry for entry, probe in required if probe not in ignored]


@register
class GitignoreMissing(Check):
    id = "gitignore-missing"
    title = "No .gitignore"
    severity = Severity.MEDIUM
    category = Category.MAINTENANCE
    fixable = True

    def run(self, repo: RepoContext) -> list[Finding]:
        if repo.exists(".gitignore"):
            return []
        eco = ", ".join(sorted(repo.ecosystems)) or "generic"
        return [
            self.finding(
                f"The repository has no .gitignore (ecosystem: {eco}).",
                key="gitignore",
            )
        ]

    def fix(self, repo: RepoContext, findings: list[Finding]) -> Patch | None:
        entries = [entry for entry, _ in required_ignores(repo)]
        content = f"# repo-doctor: created {repo.now:%Y-%m-%d}\n" + "\n".join(entries) + "\n"
        return Patch(
            check_id=self.id,
            title="New .gitignore",
            summary="+ " + ", ".join(entries),
            changes=[_create(repo, ".gitignore", content)],
        )


@register
class GitignoreIncomplete(Check):
    id = "gitignore-incomplete"
    title = "Incomplete .gitignore"
    severity = Severity.MEDIUM
    category = Category.MAINTENANCE
    fixable = True

    def run(self, repo: RepoContext) -> list[Finding]:
        if not repo.exists(".gitignore"):
            return []  # handled by gitignore-missing
        missing = missing_ignores(repo)
        if not missing:
            return []
        # MEDIUM only when an unignored .env really sits in the working tree (#197);
        # a missing pattern without such a file is prevention, not a problem
        env_files = [
            f
            for f in repo.all_files
            if PurePosixPath(f).name.startswith(".env") and not _env_template(f)
        ]
        severity = (
            Severity.MEDIUM
            if any(m.startswith(".env") for m in missing) and env_files
            else Severity.LOW
        )
        return [
            self.finding(
                "missing {join}".format(join=", ".join(missing)),
                severity=severity,
                path=".gitignore",
                key="gitignore-incomplete",
                missing=missing,
            )
        ]

    def fix(self, repo: RepoContext, findings: list[Finding]) -> Patch | None:
        missing: list[str] = []
        for f in findings:
            value = f.data.get("missing", [])
            if isinstance(value, list):
                missing.extend(m for m in value if m not in missing)
        if not missing:
            return None
        change = FileChange(
            path=".gitignore",
            action="append",
            content="\n".join(missing),
            header=f"# repo-doctor: added {repo.now:%Y-%m-%d}",
            old=repo.read_text(".gitignore"),
        )
        return Patch(
            check_id=self.id,
            title="Complete .gitignore",
            summary="+ " + ", ".join(missing),
            changes=[change],
        )


BINARY_EXT = re.compile(
    r"\.(zip|tar|gz|tgz|bz2|xz|7z|rar|exe|dll|so|dylib|jar|war|bin|iso|img|dmg|apk|msi|deb|rpm|"
    r"mp4|mov|avi|mkv|mp3|wav|flac|psd|ai|sqlite|db|pdf|parquet|onnx|pt|pth|h5|ckpt|safetensors)$",
    re.IGNORECASE,
)


@register
class LargeFiles(Check):
    id = "large-files"
    title = "Large files outside Git LFS"
    severity = Severity.MEDIUM
    category = Category.MAINTENANCE

    def run(self, repo: RepoContext) -> list[Finding]:
        if repo.head is None:
            return []
        limit = int(repo.config.limits.large_file_mb * 1024 * 1024)
        bin_limit = repo.config.limits.binary_file_kb * 1024
        entries = repo.git.ls_tree_sizes("HEAD")
        candidates = [
            e
            for e in entries
            if e.size > limit or (e.size > bin_limit and BINARY_EXT.search(e.path))
        ]
        lfs = repo.git.check_attr("filter", [e.path for e in candidates])
        findings: list[Finding] = []
        current_blobs = {e.sha for e in entries}
        for e in sorted(candidates, key=lambda e: -e.size):
            if lfs.get(e.path) == "lfs":
                continue
            kind = "binary" if BINARY_EXT.search(e.path) else "file"
            sev = Severity.MEDIUM if e.size > limit else Severity.LOW
            findings.append(
                self.finding(
                    f"{kind} {_human(e.size)} in the current tree",
                    severity=sev,
                    path=e.path,
                    key=f"tree:{e.path}",
                    size=e.size,
                )
            )
        findings.extend(self._history(repo, limit, current_blobs))
        return findings

    def _history(self, repo: RepoContext, limit: int, current: set[str]) -> list[Finding]:
        """Blobs over the limit that are no longer in the current tree (but still enlarge the clone)."""
        omitted: list[str] = []
        try:
            for line in repo.git.stream_lines(
                "rev-list",
                "--objects",
                "--all",
                f"--filter=blob:limit={limit + 1}",
                "--filter-print-omitted",
                timeout=repo.config.limits.history_timeout_s,
            ):
                if line.startswith("~"):
                    sha = line[1:].strip()
                    if sha not in current:
                        omitted.append(sha)
        except GitTimeout:
            return [
                self.incomplete(
                    "the history is too large, it was not fully checked for large files"
                )
            ]
        if not omitted:
            return []
        sizes = repo.git.run(
            "cat-file",
            "--batch-check=%(objectname) %(objecttype) %(objectsize)",
            input="\n".join(omitted) + "\n",
            check=False,
        )
        findings = []
        names = self._names_for(repo, set(omitted))
        for line in sizes.splitlines():
            parts = line.split()
            if len(parts) != 3 or parts[1] != "blob" or int(parts[2]) <= limit:
                continue
            sha, size = parts[0], int(parts[2])
            path = names.get(sha) or f"blob {sha[:7]}"
            findings.append(
                self.finding(
                    f"{_human(size)} in history (no longer in the current tree, but it enlarges every clone)",
                    path=path,
                    key=f"history:{sha}",
                    size=size,
                )
            )
        return findings

    @staticmethod
    def _names_for(repo: RepoContext, shas: set[str]) -> dict[str, str]:
        names: dict[str, str] = {}
        try:
            for line in repo.git.stream_lines(
                "rev-list", "--objects", "--all", timeout=repo.config.limits.history_timeout_s
            ):
                sha, _sep, path = line.partition(" ")
                if sha in shas and path:
                    names.setdefault(sha, path)
                    if len(names) == len(shas):
                        break
        except GitTimeout:
            pass
        return names


def _human(size: int) -> str:
    value = float(size)
    for unit in ("B", "KB", "MB", "GB"):
        if value < 1024 or unit == "GB":
            return f"{value:.0f} {unit}" if unit == "B" else f"{value:.1f} {unit}"
        value /= 1024
    return f"{value:.1f} GB"  # pragma: no cover
