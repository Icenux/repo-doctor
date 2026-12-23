"""Core data models (pydantic v2). Independent of the UI."""

from __future__ import annotations

import difflib
import fnmatch
import hashlib
from datetime import UTC, datetime
from enum import StrEnum
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field


class Severity(StrEnum):
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"

    @property
    def rank(self) -> int:
        return {"high": 3, "medium": 2, "low": 1}[self.value]

    @property
    def symbol(self) -> str:
        return {"high": "▲", "medium": "◆", "low": "●"}[self.value]

    @property
    def short(self) -> str:
        return {"high": "HIGH", "medium": "MED", "low": "LOW"}[self.value]

    @classmethod
    def parse(cls, value: str) -> Severity:
        aliases = {"med": "medium", "hi": "high", "lo": "low"}
        return cls(aliases.get(value.lower(), value.lower()))


# How sure a check is about a finding (#252). A guess is shown, but does not set the HIGH band.
# (No docstring: it would end up in the report's JSON schema.)
class Confidence(StrEnum):
    CERTAIN = "certain"
    LIKELY = "likely"
    GUESS = "guess"

    @property
    def rank(self) -> int:
        return {"certain": 3, "likely": 2, "guess": 1}[self.value]

    @property
    def label(self) -> str:
        return {
            "certain": "certain",
            "likely": "likely",
            "guess": "guess",
        }[self.value]


class Category(StrEnum):
    SECURITY = "security"
    MAINTENANCE = "maintenance"
    GIT = "git"
    FORGE = "forge"

    @property
    def label(self) -> str:
        return {
            "security": "Security",
            "maintenance": "Maintenance",
            "git": "Git state",
            "forge": "Hosting",
        }[self.value]


class Location(BaseModel):
    model_config = ConfigDict(frozen=True)

    path: str | None = None
    line: int | None = None
    commit: str | None = None
    commit_date: datetime | None = None

    def render(self) -> str:
        parts: list[str] = []
        if self.path:
            parts.append(f"{self.path}:{self.line}" if self.line else self.path)
        if self.commit:
            parts.append(f"commit {self.commit[:7]}")
        if self.commit_date:
            parts.append(self.commit_date.strftime("%-d. %-m. %Y"))
        return " · ".join(parts)


class Finding(BaseModel):
    """One finding. `snippet` is always already masked – the model never carries a raw secret."""

    model_config = ConfigDict(frozen=True)

    check_id: str
    severity: Severity
    category: Category
    title: str
    message: str
    # confidence of the finding (#252); the default "certain" = check behaviour before
    # confidence existed. Not part of the fingerprint – the allowlist keeps working even if
    # the confidence changes.
    confidence: Confidence = Confidence.CERTAIN
    location: Location = Field(default_factory=Location)
    snippet: str | None = None
    kind: str | None = None
    fixable: bool = False
    key: str = ""
    data: dict[str, str | int | list[str]] = Field(default_factory=dict)

    @property
    def sets_band(self) -> bool:
        """May the finding set the band (score 1–39, HIGH triage group)? Only certain and likely."""
        return self.confidence is not Confidence.GUESS

    @property
    def band_severity(self) -> Severity:
        """Severity for the band: a HIGH guess counts as MED (it is still shown as HIGH)."""
        if self.severity is Severity.HIGH and not self.sets_band:
            return Severity.MEDIUM
        return self.severity

    def fingerprint(self, repo_name: str) -> str:
        """Stable hash of the finding for the allowlist (independent of the line number)."""
        raw = "\0".join(
            [self.check_id, repo_name, self.location.path or "", self.key or self.message]
        )
        return hashlib.sha256(raw.encode()).hexdigest()[:16]


class RemoteInfo(BaseModel):
    name: str
    url: str  # redacted (no credentials)
    host: str | None = None
    owner_path: str | None = None
    forge: str | None = None  # name of the connected hosting


class RepoState(BaseModel):
    branch: str | None = None
    detached: bool = False
    head: str | None = None
    default_branch: str | None = None
    uncommitted: int = 0
    unpushed: int = 0  # unpushed commits in all local branches (`Git.unpushed_total`)
    # current branch vs. its upstream at scan time (`Git.tracking`, same as Sync);
    # None = no upstream, detached HEAD, or a result from an older version
    upstream: str | None = None
    ahead: int | None = None
    behind: int | None = None
    last_commit: datetime | None = None
    pulse: list[int] = Field(default_factory=list)  # commits per day, oldest first
    commit_count: int = 0
    root_commit: str | None = None  # oldest root commit of HEAD (duplicate clones without a remote)


class LanguageShare(BaseModel):
    name: str
    bytes: int


class EcosystemInfo(BaseModel):
    name: str  # python, node, rust, go
    managers: list[str] = Field(default_factory=list)  # uv, npm, pnpm, cargo…
    direct: int = 0  # direct dependencies
    total: int = 0  # all (from the lockfile)


class AuthorCount(BaseModel):
    name: str
    commits: int


class RepoDetails(BaseModel):
    """Repo details for the card and reports (offline from git; `forge_*` from the hosting API)."""

    languages: list[LanguageShare] = Field(default_factory=list)  # largest first
    files: int | None = None
    worktree_bytes: int | None = None  # total size of the files in HEAD
    git_bytes: int | None = None  # objekty v .git
    ecosystems: list[EcosystemInfo] = Field(default_factory=list)
    license: str | None = None
    first_commit: datetime | None = None
    commits_30d: int | None = None
    commits_year: int | None = None
    authors: int | None = None
    top_authors: list[AuthorCount] = Field(default_factory=list)
    branches: int | None = None
    last_tag: str | None = None
    last_tag_date: datetime | None = None
    forge_description: str | None = None
    forge_topics: list[str] = Field(default_factory=list)
    forge_stars: int | None = None
    forge_forks: int | None = None
    forge_open_issues: int | None = None
    forge_created: datetime | None = None
    forge_pushed: datetime | None = None


Visibility = Literal["public", "private", "unknown"]


class RepoResult(BaseModel):
    path: str
    name: str
    root: str
    remotes: list[RemoteInfo] = Field(default_factory=list)
    forge: str | None = None
    visibility: Visibility = "unknown"
    web_url: str | None = None
    archived: bool = False
    state: RepoState = Field(default_factory=RepoState)
    findings: list[Finding] = Field(default_factory=list)
    allowlisted: int = 0
    # findings hidden by the allowlist (#301): the repo card shows them in a collapsed group,
    # they do not count toward the score
    hidden: list[Finding] = Field(default_factory=list)
    hidden_fakes: int = 0  # obviously made-up values from gitleaks, which are not reported
    skipped: dict[str, str] = Field(default_factory=dict)  # check_id → reason
    errors: dict[str, str] = Field(default_factory=dict)
    forge_info: dict[str, str | int | bool | None] = Field(default_factory=dict)
    details: RepoDetails = Field(default_factory=RepoDetails)
    score: int | None = 100  # None = the repo could not be checked (e.g. untrusted owner)
    untrusted_owner: bool = False  # git refused the repo because of safe.directory
    # repo only on the hosting: `path` is a cached copy, no fixes or other writes are offered
    hosting_only: bool = False
    # the hosting copy of the repo could not be updated before the scan: the repo was not
    # checked (score None), so the result is not from an old commit; text = why
    stale_copy: str | None = None
    duration_ms: int = 0

    def counts(self) -> dict[Severity, int]:
        result = dict.fromkeys(Severity, 0)
        for f in self.findings:
            result[f.severity] += 1
        return result

    @property
    def worst(self) -> Severity | None:
        if not self.findings:
            return None
        return max((f.severity for f in self.findings), key=lambda s: s.rank)

    @property
    def worst_band(self) -> Severity | None:
        """Worst finding for the band – a HIGH guess does not put the repo in HIGH (#252)."""
        if not self.findings:
            return None
        return max((f.band_severity for f in self.findings), key=lambda s: s.rank)


class ScanSummary(BaseModel):
    repos: int = 0
    by_severity: dict[Severity, int] = Field(default_factory=lambda: dict.fromkeys(Severity, 0))
    health: int = 100
    no_pulse: int = 0


class ScanResult(BaseModel):
    schema_version: int = 1
    tool_version: str = ""
    # language of the finding texts (#230): always "en"; kept for saved scans and JSON
    # reports, so that scans saved in Czech by older versions are not shown
    language: str = "en"
    started_at: datetime = Field(default_factory=lambda: datetime.now(UTC))
    finished_at: datetime | None = None
    offline: bool = False
    roots: list[str] = Field(default_factory=list)
    repos: list[RepoResult] = Field(default_factory=list)
    warnings: list[str] = Field(default_factory=list)
    # problems per hosting (name → messages), shown on the Hostings screen
    hosting_issues: dict[str, list[str]] = Field(default_factory=dict)
    cancelled: bool = False

    def summary(self, no_pulse_days: int = 90, now: datetime | None = None) -> ScanSummary:
        from repo_doctor.scoring import is_no_pulse

        by: dict[Severity, int] = dict.fromkeys(Severity, 0)
        for repo in self.repos:
            for sev, n in repo.counts().items():
                by[sev] += n
        scored = [r.score for r in self.repos if r.score is not None]
        health = round(sum(scored) / len(scored)) if scored else 100
        no_pulse = sum(1 for r in self.repos if is_no_pulse(r, no_pulse_days, now))
        return ScanSummary(repos=len(self.repos), by_severity=by, health=health, no_pulse=no_pulse)


class FileChange(BaseModel):
    """One file change. Operations are evaluated against the current content (for chaining)."""

    path: str
    action: Literal["create", "append", "untrack", "replace"]
    content: str = ""
    header: str = ""  # comment above the appended block (append)
    old: str | None = None  # content in HEAD – for the diff preview
    # `create` on a file created by an earlier fix in the same branch (#192): append
    # `extend` if the last top-level key is `extend_after_key` (YAML list)
    extend: str = ""
    extend_after_key: str = ""

    def result(self, current: str | None, *, created_in_batch: bool = False) -> str | None:
        """New file content; `None` = remove from the index (the file stays on disk).

        `created_in_batch`: the file is not in HEAD, an earlier fix of the same batch created it.
        Then `create` is not lost but merged: ignore files get the missing lines, others `extend`.
        """
        if self.action == "untrack":
            return None
        if self.action == "replace":
            # the whole new content – only if nobody changed the file since the proposal
            if current == self.old:
                return self.content
            return _replace_lossless(current, self.old, self.content)
        if self.action == "create":
            if current is None:
                return self.content
            if not created_in_batch:
                return current  # do not overwrite an existing file
            if is_line_list(self.path):
                return _merge_lines(current, self.content, "", ignore=True)
            if self.extend and last_top_level_key(current) == self.extend_after_key:
                eol = line_ending(current)
                extend = self.extend.replace("\n", eol) if eol != "\n" else self.extend
                return current + ("" if current.endswith("\n") else eol) + extend
            return current
        return _merge_lines(current, self.content, self.header, ignore=is_line_list(self.path))


def line_ending(text: str) -> str:
    """Line ending of the file: `\\r\\n` if every line has it, otherwise `\\n`."""
    crlf = text.count("\r\n")
    return "\r\n" if crlf and crlf == text.count("\n") else "\n"


def decode_blob(blob: bytes | None) -> str | None:
    """File content for fixes: non-UTF-8 bytes pass through losslessly (`surrogateescape`, #259)."""
    return blob.decode("utf-8", "surrogateescape") if blob is not None else None


def encode_text(text: str) -> bytes:
    return text.encode("utf-8", "surrogateescape")


def lossy(text: str) -> str:
    """The text as checks see it (`RepoContext.read_text`): non-UTF-8 bytes as U+FFFD.

    File content in fixes carries non-UTF-8 bytes as `surrogateescape` (#259)."""
    return text.encode("utf-8", "surrogateescape").decode("utf-8", "replace")


def _replace_lossless(current: str | None, old: str | None, content: str) -> str | None:
    """`replace` on a file with non-UTF-8 bytes (#259): the check proposed a change against the
    U+FFFD form (`old`), but the file in git has the original bytes. Unchanged lines are taken
    from `current` (the bytes stay), changed ones from `content`. If a changed line would lose
    bytes, or the file really changed since the proposal, the file is left unchanged."""
    if current is None or old is None or lossy(current) != old:
        return current
    cur_lines = current.splitlines(keepends=True)
    old_lines = old.splitlines(keepends=True)
    if len(cur_lines) != len(old_lines):  # pragma: no cover - U+FFFD does not add lines
        return current
    new_lines = content.splitlines(keepends=True)
    out: list[str] = []
    matcher = difflib.SequenceMatcher(None, old_lines, new_lines, autojunk=False)
    for tag, i1, i2, j1, j2 in matcher.get_opcodes():
        if tag == "equal":
            out.extend(cur_lines[i1:i2])
            continue
        if any(line != lossy(line) for line in cur_lines[i1:i2]):
            return current  # the changed line carries non-UTF-8 bytes – do not damage it
        out.extend(new_lines[j1:j2])
    return "".join(out)


def is_line_list(path: str) -> bool:
    """The file is an unordered list of lines (`.gitignore`, `.dockerignore`…)."""
    return path.rsplit("/", 1)[-1].endswith("ignore")


def last_top_level_key(text: str) -> str:
    """Last top-level YAML key (ignoring comments and list items), otherwise ""."""
    top = [
        line.split(":", 1)[0]
        for line in text.splitlines()
        if line and not line[0].isspace() and not line.startswith(("#", "-"))
    ]
    return top[-1] if top else ""


def ignore_covers(have: str, new: str) -> bool:
    """Rule `have` in an ignore file covers `new` (`.env` covers both `/.env` and `.env/`).

    Only certain cases: the same pattern, or `have` without an inner slash (applies in every
    folder) whose name or simple `*` pattern matches the last part of `new`. A rule for
    folders only (`x/`) does not cover `x`.
    """
    have, new = have.strip(), new.strip()
    if have == new:
        return True
    if not have or not new or have.startswith(("!", "#")) or new.startswith(("!", "#")):
        return False
    if have.endswith("/") and not new.endswith("/"):
        return False
    have_name, new_name = have.rstrip("/"), new.rstrip("/")
    if new_name == have_name:  # `x` covers `x/`
        return True
    if "/" in have_name or any(c in have_name for c in "[?\\") or "**" in have_name:
        return False
    # a pattern without a slash applies in every folder: `.env` covers `/config/.env`, `.env.*`
    # covers `/.env.production` (`*` within one path part means the same as in fnmatch)
    return fnmatch.fnmatchcase(new_name.rsplit("/", 1)[-1], have_name)


def _merge_lines(current: str | None, content: str, header: str, *, ignore: bool = False) -> str:
    """Add lines from `content` that are not in the file yet (below the `header` comment).

    `ignore`: the file is a list of patterns (`.gitignore`); a pattern already covered by
    another line is skipped too (#213: `.env` from one fix and `/.env` from another)."""
    lines = [line.strip() for line in (current or "").splitlines()]
    existing = set(lines)
    additions: list[str] = []
    for line in content.splitlines():
        key = line.strip()
        if not key or key in existing:
            continue
        if ignore and any(ignore_covers(have, key) for have in existing):
            continue
        existing.add(key)
        additions.append(line)
    if not additions:
        return current if current is not None else ""
    base = current or ""
    eol = line_ending(base)  # appended lines use the file's line endings (#259)
    if base and not base.endswith("\n"):
        base += eol
    block = ([header] if header else []) + additions
    separator = eol if base.strip() else ""
    return base + separator + eol.join(block) + eol


class LocalAction(BaseModel):
    """A change only in the user's repo `.git/` (nothing is committed), e.g. a local `user.email`.

    `display_old`/`display_new` are the forms shown in the preview (e.g. a masked e-mail).
    """

    kind: Literal["git_config", "hook"]
    key: str  # config key, or hook name (`pre-push`)
    value: str  # new value, or hook content
    description: str
    display_old: str | None = None
    display_new: str | None = None


class Patch(BaseModel):
    """A proposed fix. Generating the patch changes nothing; applying it is a separate step."""

    check_id: str
    title: str
    summary: str
    changes: list[FileChange] = Field(default_factory=list)
    notes: list[str] = Field(default_factory=list)
    local: list[LocalAction] = Field(default_factory=list)
    variant: str = ""  # several alternatives of one check (the user picks one)
    details: str = ""  # longer text for the commit body (and PR description), not the list

    @property
    def key(self) -> str:
        return f"{self.check_id}:{self.variant}" if self.variant else self.check_id

    @property
    def local_only(self) -> bool:
        return not self.changes and bool(self.local)

    @property
    def commit_message(self) -> str:
        body = f"{self.summary}\n\n{self.details}" if self.details else self.summary
        return f"chore(repo-doctor): {self.check_id}\n\n{body}\n"

    def diff(self) -> str:
        from repo_doctor.fixes import render_diff

        result: str = render_diff(self)
        return result
