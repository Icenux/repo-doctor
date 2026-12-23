"""Tree hygiene: conflict markers, committed artifacts, broken symlinks, name collisions,
line endings, submodules and files that should have gone through Git LFS."""

from __future__ import annotations

import posixpath
import re
from collections import defaultdict
from pathlib import PurePosixPath

from repo_doctor.checks.base import Check, RepoContext, register
from repo_doctor.checks.hygiene import _human
from repo_doctor.models import Category, FileChange, Finding, Patch, Severity, decode_blob
from repo_doctor.words import count

MAX_FILES = 25  # listing more findings of one kind per repo file by file makes no sense
_SYMLINK = "120000"
_GITLINK = "160000"

_MARK_START = re.compile(r"^<{7}(?: |$)", re.MULTILINE)
_MARK_MID = re.compile(r"^={7}$", re.MULTILINE)
_MARK_END = re.compile(r"^>{7}(?: |$)", re.MULTILINE)


@register
class ConflictMarkers(Check):
    id = "conflict-markers"
    title = "Leftover merge-conflict markers"
    severity = Severity.MEDIUM
    category = Category.MAINTENANCE

    def run(self, repo: RepoContext) -> list[Finding]:
        findings: list[Finding] = []
        for path in repo.tracked_files:
            text = repo.read_text(path)
            if text is None or "<<<<<<<" not in text:
                continue
            start = _MARK_START.search(text)
            if start is None:
                continue
            mid = _MARK_MID.search(text, start.end())
            if mid is None or _MARK_END.search(text, mid.end()) is None:
                continue
            line = text.count("\n", 0, start.start()) + 1
            findings.append(
                self.finding(
                    "The file contains unresolved conflict markers (<<<<<<<, =======, >>>>>>>).",
                    path=path,
                    line=line,
                    key=f"conflict:{path}",
                )
            )
            if len(findings) >= MAX_FILES:
                break
        return findings


ARTIFACT_DIRS = frozenset(
    {
        "node_modules",
        "__pycache__",
        ".venv",
        "venv",
        ".tox",
        ".pytest_cache",
        ".mypy_cache",
        ".ruff_cache",
        ".next",
        ".nuxt",
        ".gradle",
    }
)
ARTIFACT_FILES = frozenset({".ds_store", "thumbs.db", "desktop.ini"})
ARTIFACT_SUFFIXES = (".pyc", ".pyo")


def _artifact_group(path: str, rust: bool) -> str | None:
    """Which artifact a tracked path is: a directory (e.g. `node_modules`) or a single file."""
    parts = path.split("/")
    for i, part in enumerate(parts[:-1]):
        if part in ARTIFACT_DIRS or (rust and i == 0 and part == "target"):
            return "/".join(parts[: i + 1])
    name = parts[-1]
    if name.lower() in ARTIFACT_FILES or name.endswith(ARTIFACT_SUFFIXES):
        return "/".join(parts[:-1]) + "/" + name if len(parts) > 1 else name
    return None


def _ignore_pattern(group: str, rust: bool) -> str:
    """Generic .gitignore rule for a group of artifacts (applies in subfolders too)."""
    name = group.rsplit("/", 1)[-1]
    if rust and group == "target":
        return "/target/"
    if name in ARTIFACT_DIRS:
        return f"{name}/"
    if name.endswith(ARTIFACT_SUFFIXES):
        return "*" + name[name.rindex(".") :]
    return name


@register
class CommittedArtifacts(Check):
    id = "committed-artifacts"
    title = "Committed build artifacts and caches"
    severity = Severity.MEDIUM
    category = Category.MAINTENANCE
    fixable = True

    def fix(self, repo: RepoContext, findings: list[Finding]) -> Patch | None:
        """Stop tracking (`git rm --cached`) and extend .gitignore – the files stay on disk.

        Artifacts are generated, so elsewhere they just need to be rebuilt; local merge and
        Sync restore them after the merge on their own (#198)."""
        groups = {f.location.path for f in findings if f.location.path}
        if not groups:
            return None
        rust = "Cargo.toml" in repo.tracked_set
        paths = [p for p in repo.tracked_files if _artifact_group(p, rust) in groups]
        if not paths:
            return None
        current = repo.read_text(".gitignore")
        have = {line.strip().strip("/") for line in (current or "").splitlines()}
        entries = [
            e
            for e in dict.fromkeys(_ignore_pattern(g, rust) for g in sorted(groups))
            if e.strip("/") not in have  # `node_modules` and `node_modules/` are the same rule
        ]
        changes = []
        if entries:
            changes.append(
                FileChange(
                    path=".gitignore",
                    action="append",
                    content="\n".join(entries),
                    header=f"# repo-doctor: generated files and caches ({repo.now:%Y-%m-%d})",
                    old=current,
                )
            )
        changes += [FileChange(path=p, action="untrack") for p in paths]
        return Patch(
            check_id=self.id,
            title="Stop tracking build artifacts and caches",
            summary="git rm --cached {groups} ({files}), adds to .gitignore; the files stay on disk".format(
                groups=", ".join(sorted(groups)),
                files=count(len(paths), "file", "files"),
            ),
            changes=changes,
            notes=[
                "After the fix branch is merged, git deletes the files from disk; local merge and Sync in repo-doctor restore them. Elsewhere just regenerate them (e.g. npm install, a new build)."
            ],
        )

    def run(self, repo: RepoContext) -> list[Finding]:
        groups: dict[str, int] = defaultdict(int)
        rust = "Cargo.toml" in repo.tracked_set
        for path in repo.tracked_files:
            group = _artifact_group(path, rust)
            if group is not None:
                groups[group] += 1
        findings = []
        for group, n in sorted(groups.items()):
            findings.append(
                self.finding(
                    "{files} in git, but they belong in .gitignore (generated or local)".format(
                        files=count(n, "file", "files")
                    ),
                    path=group,
                    key=f"artifact:{group}",
                    files=n,
                )
            )
        return findings


@register
class BrokenSymlinks(Check):
    id = "broken-symlinks"
    title = "Broken symlinks"
    severity = Severity.LOW
    category = Category.MAINTENANCE

    def run(self, repo: RepoContext) -> list[Finding]:
        if repo.git.is_bare():
            return []
        findings: list[Finding] = []
        for entry in repo.git.ls_files_stage():
            if entry.mode != _SYMLINK or entry.path not in repo.tracked_set:
                continue
            raw = repo.git.run_bytes("cat-file", "blob", entry.sha, check=False).stdout
            target = raw.decode("utf-8", "replace").strip()
            if not target or "\0" in target:
                continue
            inside = _inside_repo(entry.path, target)
            if inside is None:
                findings.append(
                    self.finding(
                        f'The symlink points outside the repository ("{target[:200]}"); it will not work on another machine.',
                        path=entry.path,
                        key=f"symlink-outside:{entry.path}",
                    )
                )
            elif not self._exists(repo, inside):
                findings.append(
                    self.finding(
                        f'The symlink points to "{target[:200]}", which does not exist.',
                        path=entry.path,
                        key=f"symlink:{entry.path}",
                    )
                )
            if len(findings) >= MAX_FILES:
                break
        return findings

    @staticmethod
    def _exists(repo: RepoContext, inside: str) -> bool:
        """Whether the target exists according to the index (a tracked file or a directory with some file).

        The disk is not touched: foreign symlinks in the path could lead out of the repo, and a symlink
        to a file a clone does not get (untracked, ignored) is broken for others anyway.
        """
        if inside == "." or inside in repo.tracked_set:
            return True
        prefix = inside + "/"
        return any(f.startswith(prefix) for f in repo.tracked_files)


def _inside_repo(link: str, target: str) -> str | None:
    """Symlink target as a path inside the repo, computed from the text only (without touching the
    file system). `None` when it points outside or cannot be interpreted unambiguously: absolute
    path, backslash (UNC, Windows paths), drive letter, `..`."""
    if target.startswith("/") or "\\" in target or re.match(r"[A-Za-z]:", target):
        return None
    joined = posixpath.normpath(posixpath.join(posixpath.dirname(link), target))
    if joined == ".." or joined.startswith("../"):
        return None
    return joined


@register
class CaseCollisions(Check):
    id = "case-collisions"
    title = "Paths that differ only by letter case"
    severity = Severity.MEDIUM
    category = Category.MAINTENANCE

    def run(self, repo: RepoContext) -> list[Finding]:
        spellings: dict[str, set[str]] = defaultdict(set)
        for path in repo.tracked_files:
            pure = PurePosixPath(path)
            for i in range(1, len(pure.parts) + 1):
                prefix = "/".join(pure.parts[:i])
                spellings[prefix.casefold()].add(prefix)
        reported: list[str] = []
        findings: list[Finding] = []
        for folded in sorted(spellings, key=lambda p: (p.count("/"), p)):
            variants = spellings[folded]
            if len(variants) < 2 or any(folded.startswith(r + "/") for r in reported):
                continue
            reported.append(folded)
            findings.append(
                self.finding(
                    "On macOS and Windows these paths collapse into one: {names}.".format(
                        names=", ".join(sorted(variants))
                    ),
                    path=sorted(variants)[0],
                    key=f"case:{folded}",
                )
            )
            if len(findings) >= MAX_FILES:
                break
        return findings


_CRLF_NATIVE = (".bat", ".cmd", ".ps1", ".sln", ".vbs", ".reg")


def _ext(path: str) -> str:
    """Lowercase extension with the dot (`.bat`), otherwise ""."""
    name = path.rsplit("/", 1)[-1]
    return "." + name.rsplit(".", 1)[1].lower() if "." in name else ""


MAX_NORMALIZE = (
    500  # more files to convert is likely intentional (Windows project) – only .gitattributes
)


@register
class LineEndings(Check):
    id = "line-endings"
    title = "Inconsistent line endings"
    severity = Severity.LOW
    category = Category.MAINTENANCE
    fixable = True

    def fix(self, repo: RepoContext, findings: list[Finding]) -> Patch | None:
        """`* text=auto` in .gitattributes and conversion of CRLF/mixed text files in git to LF
        (what `git add --renormalize .` would do). Native CRLF files (.bat, .ps1…)
        get `text eol=crlf`: git stores them with LF (otherwise they would stay modified in the
        working tree after the fix, #259) and they keep CRLF on disk. Conversion is byte-wise,
        the file encoding does not matter; a file with a null byte (binary) is not converted."""
        if not findings:
            return None
        tracked = repo.tracked_set
        targets: list[str] = []
        native: set[str] = set()
        keep: set[str] = set()  # extensions we do not add `text eol=crlf` for
        for info in repo.git.ls_files_eol():
            if info.path not in tracked:
                continue
            ext = _ext(info.path)
            if ext in _CRLF_NATIVE:
                native.add(ext)
                # own rule or a binary file: `text` after it would override it
                if info.attr or info.index == "-text":
                    keep.add(ext)
            if info.index in ("crlf", "mixed") and not info.attr.startswith(
                ("text", "eol", "-text")
            ):
                targets.append(info.path)
        changes: list[FileChange] = []
        notes: list[str] = []
        skipped: list[str] = []
        if len(targets) <= MAX_NORMALIZE:
            for path in targets:
                old = decode_blob(repo.git.show_file("HEAD", path))
                if old is None or "\0" in old:
                    skipped.append(path)
                    continue
                changes.append(
                    FileChange(
                        path=path, action="replace", content=old.replace("\r\n", "\n"), old=old
                    )
                )
        else:
            # content is not converted – `text` would leave native CRLF files modified in git
            native = set()
            notes.append(
                f"There are {len(targets)} files with CRLF – only .gitattributes is added; convert the content by hand: git add --renormalize . && git commit"
            )
        if skipped:
            notes.append(
                "Not converted (binary file): {paths}".format(paths=", ".join(skipped[:10]))
            )
            # `text` would show a binary file with CRLF as modified in the working tree
            keep |= {_ext(p) for p in skipped}
        rules = ["* text=auto", *(f"*{ext} text eol=crlf" for ext in sorted(native - keep))]
        converted = len(changes)
        changes.insert(
            0,
            FileChange(
                path=".gitattributes",
                action="append",
                content="\n".join(rules),
                header=f"# repo-doctor: consistent line endings ({repo.now:%Y-%m-%d})",
                old=repo.read_text(".gitattributes"),
            ),
        )
        return Patch(
            check_id=self.id,
            title="Unify line endings (LF)",
            summary=".gitattributes: * text=auto; to LF {files}".format(
                files=count(converted, "file", "files")
            ),
            changes=changes,
            notes=notes,
        )

    def run(self, repo: RepoContext) -> list[Finding]:
        infos = repo.git.ls_files_eol()
        tracked = repo.tracked_set
        findings: list[Finding] = []
        lf = 0
        crlf: list[str] = []
        for info in infos:
            if info.path not in tracked:
                continue
            if info.index == "mixed" and len(findings) < MAX_FILES:
                findings.append(
                    self.finding(
                        "The file has mixed line endings in git (both LF and CRLF).",
                        path=info.path,
                        key=f"mixed:{info.path}",
                    )
                )
            elif info.index == "lf":
                lf += 1
            elif (
                info.index == "crlf"
                and not info.attr.startswith(("text", "eol"))
                and not info.path.lower().endswith(_CRLF_NATIVE)
            ):
                crlf.append(info.path)
        if crlf and lf:
            findings.append(
                self.finding(
                    "CRLF line endings in git: {files}, the rest LF, and no rule in .gitattributes unifies them (e.g. {example}).".format(
                        files=count(len(crlf), "file", "files"),
                        example=crlf[0],
                    ),
                    path=crlf[0],
                    key="policy",
                    files=len(crlf),
                )
            )
        return findings


@register
class SubmoduleState(Check):
    id = "submodule-state"
    title = "Broken or insecure submodules"
    severity = Severity.MEDIUM
    category = Category.GIT

    def run(self, repo: RepoContext) -> list[Finding]:
        gitlinks = {e.path for e in repo.git.ls_files_stage() if e.mode == _GITLINK}
        mapped, urls = self._gitmodules(repo)
        findings: list[Finding] = []
        for path in sorted(gitlinks - set(mapped.values())):
            findings.append(
                self.finding(
                    "The submodule is missing from .gitmodules, so cloning the repo fails (no submodule mapping).",
                    path=path,
                    key=f"unmapped:{path}",
                )
            )
        for name, path in sorted(mapped.items()):
            if path not in gitlinks:
                findings.append(
                    self.finding(
                        "The .gitmodules entry no longer has a matching submodule.",
                        severity=Severity.LOW,
                        path=path,
                        key=f"stale:{path}",
                    )
                )
                continue
            if not repo.exists(f"{path}/.git") and not repo.git.is_bare() and not repo.hosting_only:
                findings.append(
                    self.finding(
                        "The submodule is not checked out (git submodule update --init).",
                        severity=Severity.LOW,
                        path=path,
                        key=f"uninit:{path}",
                    )
                )
            if urls.get(name, "").lower().startswith(("http://", "git://")):
                findings.append(
                    self.finding(
                        "The submodule is fetched unencrypted ({scheme}); its content can be tampered with.".format(
                            scheme=urls[name].split(":", 1)[0]
                        ),
                        path=path,
                        key=f"insecure:{path}",
                    )
                )
        return findings

    @staticmethod
    def _gitmodules(repo: RepoContext) -> tuple[dict[str, str], dict[str, str]]:
        """({name: path}, {name: url}) from .gitmodules; empty when the file is not tracked."""
        if ".gitmodules" not in repo.tracked_set:
            return {}, {}
        out = repo.git.run(
            "config",
            "--file",
            str(repo.path / ".gitmodules"),
            "--null",
            "--get-regexp",
            r"^submodule\..*\.(path|url)$",
            check=False,
        )
        paths: dict[str, str] = {}
        urls: dict[str, str] = {}
        for item in out.split("\0"):
            key, _sep, value = item.partition("\n")
            match = re.fullmatch(r"submodule\.(.+)\.(path|url)", key)
            if match:
                (paths if match.group(2) == "path" else urls)[match.group(1)] = value
        return paths, urls


@register
class LfsNotApplied(Check):
    id = "lfs-not-applied"
    title = "Git LFS files stored directly in git"
    severity = Severity.MEDIUM
    category = Category.MAINTENANCE

    POINTER_MAX = 1024  # an LFS pointer has a few hundred bytes; a larger blob cannot be a pointer

    def run(self, repo: RepoContext) -> list[Finding]:
        if repo.head is None or not self._uses_lfs(repo):
            return []
        candidates = [e for e in repo.git.ls_tree_sizes("HEAD") if e.size > self.POINTER_MAX]
        attrs = repo.git.check_attr("filter", [e.path for e in candidates])
        findings: list[Finding] = []
        for e in sorted(candidates, key=lambda e: -e.size):
            if attrs.get(e.path) != "lfs":
                continue
            findings.append(
                self.finding(
                    f".gitattributes says this belongs in Git LFS, but the whole file ({_human(e.size)}) is stored in git.",
                    path=e.path,
                    key=f"lfs:{e.path}",
                    size=e.size,
                )
            )
            if len(findings) >= MAX_FILES:
                break
        return findings

    @staticmethod
    def _uses_lfs(repo: RepoContext) -> bool:
        for path in repo.tracked_files:
            if path.rsplit("/", 1)[-1] == ".gitattributes":
                text = repo.read_text(path)
                if text and "filter=lfs" in text:
                    return True
        return False
