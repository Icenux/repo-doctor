"""Režim MCP serveru (`repo-doctor mcp`) – nad stejným jádrem jako TUI a CLI.

Výchozí stav je jen čtení: server nic neopravuje, nefetchuje, neklonuje a nepoužívá síť
(`[mcp] network = false` → sken je offline). Nástroje vidí jen repa pod sledovanými složkami
(`[mcp] restrict_to_roots`). Zápisové nástroje (`[mcp] writes`: opravná větev, allowlist,
fast-forward, push + PR) se zapínají po jednom; vypnutý se vůbec neregistruje. Každý má
`confirm=false` = jen náhled. Výstupy jsou strukturované (pydantic), stránkované a omezené
velikostí; tajemství a e-maily v nich jsou maskované stejně jako v reportech (nálezy je nesou
už maskované, navíc vše prochází redakčním registrem).
"""

from __future__ import annotations

import asyncio
import contextlib
import re
from collections.abc import Callable
from datetime import datetime
from pathlib import Path
from typing import TYPE_CHECKING, Literal

from pydantic import BaseModel, Field

from repo_doctor import (
    __version__,
    checkdocs,
    fixes,
    history,
    i18n,
    paths,
    publish,
    secrets_scan,
    sync,
)
from repo_doctor.allowstats import allow_stats
from repo_doctor.checks import all_checks
from repo_doctor.checks.base import INCOMPLETE_ID, RepoContext
from repo_doctor.config import (
    AllowEntry,
    Config,
    ConfigError,
    ConfigStore,
    MCPWrite,
    RootConfig,
    effective_for_repo,
    load_repo_overrides,
)
from repo_doctor.gitwrap import Git, GitError
from repo_doctor.grouping import groups as finding_groups
from repo_doctor.masking import mask_email, redact
from repo_doctor.models import (
    Category,
    Finding,
    Patch,
    RepoDetails,
    RepoResult,
    ScanResult,
    Severity,
)
from repo_doctor.scoring import (
    HIGH_BAND_TOP,
    MINOR_MAX,
    PENALTY,
    PER_CHECK_CAP,
    band,
    breakdown,
    deductions,
    guessed_high,
)

if TYPE_CHECKING:
    from mcp.server.mcpserver import MCPServer

MAX_LIMIT = 100
MAX_TEXT = 500
MAX_PREVIEW = 8000
MAX_DATA_KEYS = 30  # pole `data` jednoho nálezu
MAX_DATA_ITEMS = 50  # položky seznamu v `data`, otisky jedné skupiny
# klíč verdiktu ověření tokenu v `Finding.data` (= `liveness.DATA_KEY`); modul `liveness` se
# sem schválně nenačítá – MCP server tokeny nikdy neověřuje (#258)
LIVENESS_KEY = "liveness"
StateFilter = Literal[
    "all",
    "problems",
    "clean",
    "dirty",
    "unpushed",
    "unchecked",
    "no_remote",
    "hosting_only",
    "incomplete",
]


def _safe_diff(diff: str) -> str:
    """Náhled změn pro klienta: řádky, které vypadají jako tajemství (i kontextové), se schovají.

    `redact` zná jen hodnoty, které už scanner našel; diff ale nese i okolní řádky souboru."""
    out: list[str] = []
    for line in diff.splitlines():
        # kontroluje se tělo každého řádku, i „hlavičkového“: odstraněný řádek `-- KEY=…` vypadá
        # v diffu jako `---…` a při rozlišování hlaviček by se přeskočil
        body = line[1:] if line[:1] in "+- " else line
        if next(secrets_scan.scan_line(body, "x.env", 0), None):
            out.append(f"{line[:1]}[line hidden: possible secret]")
        else:
            out.append(line)
    return "\n".join(out)


def _text(value: str | None, limit: int = MAX_TEXT) -> str:
    text = redact(value or "")
    return text if len(text) <= limit else text[: limit - 1] + "…"


# e-mailová adresa v libovolném textu (data nálezů, jména autorů, důvody allowlistu…)
_EMAIL = re.compile(r"(?<![\w.%+-])[\w.%+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,}")


def _safe(value: str | None, limit: int = MAX_TEXT) -> str:
    """Jako `_text`, navíc maskuje e-maily (`u***@domena`) – pro pole, která nesestavila
    kontrola s maskováním sama (data nálezů, údaje z hostingu, záznamy allowlistu)."""
    return _text(_EMAIL.sub(lambda m: mask_email(m.group(0)), redact(value or "")), limit)


def _safe_data(data: dict[str, str | int | list[str]]) -> dict[str, str | int | list[str]]:
    out: dict[str, str | int | list[str]] = {}
    for key, value in list(data.items())[:MAX_DATA_KEYS]:
        if isinstance(value, list):
            out[_safe(key, 60)] = [_safe(str(v), 200) for v in value[:MAX_DATA_ITEMS]]
        elif isinstance(value, str):
            out[_safe(key, 60)] = _safe(value, 300)
        else:
            out[_safe(key, 60)] = value
    return out


# ------------------------------------------------------------------ modely výstupů
class Page(BaseModel):
    total: int = Field(description="Number of matching items before paging.")
    offset: int
    limit: int
    next_offset: int | None = Field(description="Offset of the next page, or null when done.")


class RepoSummary(BaseModel):
    name: str
    path: str
    root: str
    score: int | None = Field(description="0–100 health score; null when the repo was unchecked.")
    band: str
    high: int
    medium: int
    low: int
    branch: str | None
    uncommitted: int
    unpushed: int
    forge: str | None
    visibility: str
    hosting_only: bool = Field(
        False, description="Only on the hosting; scanned from a cached copy, no local clone."
    )
    archived: bool = False
    untrusted_owner: bool = False
    allowlisted: int = Field(0, description="Findings hidden by the allowlist.")
    scan_incomplete: bool = Field(
        False, description="A `scan-incomplete` finding: some check could not finish."
    )


class RepoList(BaseModel):
    page: Page
    repos: list[RepoSummary]


class RemoteSummary(BaseModel):
    name: str
    url: str = Field(description="Remote URL without credentials.")
    forge: str | None
    host: str | None = None
    owner_path: str | None = None


class SyncOut(BaseModel):
    """Current branch against its upstream, read from local refs (no fetch)."""

    state: str = Field(
        description="clean | ahead | behind | diverged | no-upstream | detached | untrusted | error"
    )
    upstream: str | None = None
    ahead: int = 0
    behind: int = 0
    dirty: int = Field(0, description="Changed tracked files (staged, modified, conflicted).")
    can_fast_forward: bool = False
    reason: str | None = Field(None, description="Why a fast-forward is not possible now.")


class CommitOut(BaseModel):
    sha: str
    subject: str


class FixBranchOut(BaseModel):
    """Publishing state of the repo-doctor fix branch, from local refs only."""

    branch: str | None = Field(
        None, description="Newest unmerged `repo-doctor/fixes-*` branch; null when none."
    )
    default_branch: str | None = None
    remote: str | None = None
    pushed: bool | None = Field(
        None, description="The branch is on the remote in the same state; null without a remote."
    )
    commits: list[CommitOut] = Field(default_factory=list)
    can_merge_local: bool = False
    merge_local_note: str = ""
    no_remote: bool = False
    default_ahead: int = Field(0, description="Commits of the default branch not on any remote.")
    note: str = Field("", description="Why there is nothing to publish, or why no remote.")


class RepoStatus(BaseModel):
    name: str
    path: str
    branch: str | None
    detached: bool
    head: str | None
    default_branch: str | None
    uncommitted: int
    unpushed: int
    last_commit: str | None
    untrusted_owner: bool
    hosting_only: bool
    remotes: list[RemoteSummary]
    errors: dict[str, str]
    forge: str | None = None
    visibility: str = "unknown"
    archived: bool = False
    web_url: str | None = None
    commit_count: int = 0
    pulse_30d: list[int] = Field(
        default_factory=list, description="Commits per day over the last 30 days, oldest first."
    )
    sync: SyncOut | None = Field(
        None,
        description="Ahead/behind against the upstream from local refs (no fetch); null for a "
        "hosting-only or untrusted repository.",
    )
    fix_branch: FixBranchOut | None = Field(
        None,
        description="Publishing state of the fix branch (local refs; PR and CI on the hosting "
        "are not read); null for a hosting-only or untrusted repository.",
    )


class SeverityDeduction(BaseModel):
    severity: str
    findings: int
    points: int = Field(description="Points deducted after the per-check caps.")
    cap: int = Field(description="Most points one check can deduct at this severity.")
    capped: bool = Field(description="A per-check cap applied (points < findings × penalty).")


class ScoreBreakdown(BaseModel):
    """How the score is composed, like the score line on the repository card."""

    by_severity: list[SeverityDeduction]
    guessed_high: SeverityDeduction | None = Field(
        None,
        description="HIGH findings with confidence `guess`: deduct points, never set the "
        "HIGH band.",
    )
    high_points: int = Field(description="Deduction of certain/likely HIGH findings.")
    minor_raw: int = Field(description="Deduction of MED, LOW and HIGH guesses before damping.")
    minor: int = Field(description="`minor_raw` after damping (approaches `minor_max`).")
    minor_max: int = MINOR_MAX
    high_band_top: int = Field(
        HIGH_BAND_TOP, description="With a certain/likely HIGH finding the score is 1–this."
    )


class HostingOut(BaseModel):
    """Hosting data from the last online scan (repository card header)."""

    ci: str | None = Field(None, description="Last CI state on the default branch.")
    ci_number: int | None = None
    protected: bool | None = Field(None, description="Default-branch protection; null = unknown.")
    alerts: int | None = Field(None, description="Open security alerts; null = unknown.")
    open_prs: int | None = None
    default_branch: str | None = None


class DetailsOut(RepoDetails):
    """Languages, size, dependencies, history and hosting data (field names as in the JSON
    report `repos[].details`); texts masked."""


class RepoCard(BaseModel):
    name: str
    path: str
    score: int | None
    band: str
    counts: dict[str, int]
    score_breakdown: ScoreBreakdown | None = Field(
        None, description="null when the repository could not be checked."
    )
    hosting: HostingOut | None = Field(
        None, description="null without hosting data; then `hosting_note` says why."
    )
    hosting_note: str | None = None
    details: DetailsOut
    allowlisted: int
    hidden_fakes: int = Field(
        description="Obviously made-up secret values hidden (config hide_fake_secrets)."
    )
    skipped: dict[str, str] = Field(description="check id → why the check was skipped.")
    errors: dict[str, str]


class FindingOut(BaseModel):
    repo: str
    check_id: str
    severity: str
    confidence: str = Field(
        "certain",
        description="certain | likely | guess. A guess (e.g. a secret in docs, a .env with "
        "placeholders only) never puts the repo into the HIGH band.",
    )
    category: str
    title: str
    message: str
    location: str | None = None
    snippet: str | None = Field(None, description="Already masked excerpt (never the raw secret).")
    fixable: bool = Field(
        description="An automatic fix is offered. For deps-vulnerable the registry may still "
        "refuse it when the fix is applied (the reason is then shown instead of the fix)."
    )
    fingerprint: str = Field(description="Stable id of the finding; pass it to `allowlist_add`.")
    kind: str | None = Field(None, description="Rule within the check (e.g. the secret type).")
    path: str | None = None
    line: int | None = None
    commit: str | None = None
    commit_date: str | None = None
    data: dict[str, str | int | list[str]] = Field(
        default_factory=dict,
        description="Check details (e.g. missing items, vulnerability IDs), masked; lists are "
        f"cut to {MAX_DATA_ITEMS} items.",
    )
    liveness: str | None = Field(
        None,
        description="Result of a token check the user ran in the app: live | dead | unknown; "
        "null when not checked. This server never checks tokens itself.",
    )


class GroupOut(BaseModel):
    id: str = Field(description="Check ID shared by all findings of the group")
    kind: str | None = None
    title: str
    severity: str = Field(description="Most severe finding of the group")
    count: int
    fingerprints: list[str] = Field(
        description=f"Fingerprints of the grouped findings (at most {MAX_DATA_ITEMS})."
    )


class WriteOut(BaseModel):
    action: str
    applied: bool = Field(description="false = preview only; repeat the call with confirm=true.")
    summary: str
    preview: str = Field("", description="Diff or plan of what the action does (masked).")
    branch: str | None = None
    pull_request: str | None = None


class FindingList(BaseModel):
    page: Page
    findings: list[FindingOut]
    groups: list[GroupOut] = Field(
        default_factory=list,
        description="`repo_findings` only: findings of the same check and rule among all "
        "matching findings (not only this page), shown as one row in the app. Only "
        "presentation: score and allowlist work with the individual findings.",
    )


class ScanSummaryOut(BaseModel):
    available: bool
    finished_at: str | None = None
    offline: bool | None = None
    repos: int = 0
    high: int = 0
    medium: int = 0
    low: int = 0
    health: int | None = None
    language: str | None = Field(
        default=None,
        description="Language of the finding texts (they are written at scan time); "
        "null for a scan saved by an older version.",
    )
    warnings: list[str] = Field(default_factory=list)
    started_at: str | None = None
    cancelled: bool = False
    tool_version: str | None = None
    no_pulse: int = Field(0, description="Repositories without a commit for `no_pulse_days`.")
    unchecked: int = Field(0, description="Repositories that could not be checked.")
    incomplete: int = Field(0, description="Repositories with a `scan-incomplete` finding.")
    allowlisted: int = Field(0, description="Findings hidden by the allowlist, all repos.")
    hosting_issues: dict[str, list[str]] = Field(
        default_factory=dict, description="Hosting name → problems seen during the scan."
    )
    delta: dict[str, int] = Field(
        default_factory=dict,
        description="Change between the last two recorded scans (app and scheduled scans), "
        "e.g. {'high': 2, 'low': -5, 'no_pulse': 1}; empty without two recorded scans.",
    )
    delta_from: str | None = Field(None, description="Time of the older of the two scans.")
    delta_to: str | None = Field(None, description="Time of the newer of the two scans.")


class CheckExplanation(BaseModel):
    check_id: str
    title: str
    severity: str
    category: str
    text: str = Field(description="Markdown documentation (in the server's language).")


class AllowEntryOut(BaseModel):
    fingerprint: str
    check: str | None
    repo: str | None = Field(description="Repository name; null = applies to every repo.")
    kind: str | None = Field(
        description="false_positive | accepted_risk | test_data; null = older entry or "
        "a free-text reason."
    )
    reason: str


class NoisyCheck(BaseModel):
    check: str
    count: int


class AllowStatsOut(BaseModel):
    total: int
    by_kind: dict[str, int] = Field(description="Entries by kind; `none` = no kind.")
    noisy: list[NoisyCheck] = Field(description="Checks most often hidden as false positives.")


class AllowlistOut(BaseModel):
    page: Page
    entries: list[AllowEntryOut]
    stats: AllowStatsOut = Field(description="Over all entries visible to this server.")


class RootOut(BaseModel):
    path: str
    enabled: bool
    depth: int
    exclude: list[str]
    follow_symlinks: bool


class HostingConfigOut(BaseModel):
    name: str
    type: str
    url: str | None
    user: str | None
    org: str | None
    enabled: bool
    token_source: str | None = Field(
        description="Where the token comes from (keyring, file, env, cmd, none); the token "
        "itself, its variable and its command are never shown."
    )
    clone_protocol: str
    scan_remote: bool
    issues: list[str] = Field(description="Problems seen with this hosting in the last scan.")


class ToolOut(BaseModel):
    id: str
    binary: str
    purpose: str
    installed: bool
    source: str = Field(description="system | downloaded | missing")
    version: str | None = Field(None, description="Only for a binary downloaded by repo-doctor.")
    outdated: bool = False


class MCPSettingsOut(BaseModel):
    network: bool
    restrict_to_roots: bool
    writes: list[str]


class SetupOut(BaseModel):
    roots: list[RootOut] = Field(description="Watched folders.")
    hostings: list[HostingConfigOut]
    tools: list[ToolOut] = Field(description="Optional external programs.")
    mcp: MCPSettingsOut


# ------------------------------------------------------------------ jádro
def _page(total: int, offset: int, limit: int) -> Page:
    limit = max(1, min(limit, MAX_LIMIT))
    offset = max(0, offset)
    nxt = offset + limit if offset + limit < total else None
    return Page(total=total, offset=offset, limit=limit, next_offset=nxt)


def _summary(repo: RepoResult) -> RepoSummary:
    counts = repo.counts()
    return RepoSummary(
        name=repo.name,
        path=repo.path,
        root=repo.root,
        score=repo.score,
        band=band(repo).value,
        high=counts[Severity.HIGH],
        medium=counts[Severity.MEDIUM],
        low=counts[Severity.LOW],
        branch=repo.state.branch,
        uncommitted=repo.state.uncommitted,
        unpushed=repo.state.unpushed,
        forge=repo.forge,
        visibility=repo.visibility,
        hosting_only=repo.hosting_only,
        archived=repo.archived,
        untrusted_owner=repo.untrusted_owner,
        allowlisted=repo.allowlisted,
        scan_incomplete=_incomplete(repo),
    )


def _incomplete(repo: RepoResult) -> bool:
    return any(f.check_id == INCOMPLETE_ID for f in repo.findings)


def _score_breakdown(repo: RepoResult) -> ScoreBreakdown | None:
    if repo.score is None:
        return None
    rows = [
        SeverityDeduction(
            severity=sev.value,
            findings=n,
            points=lost,
            cap=PER_CHECK_CAP[sev],
            capped=lost < n * PENALTY[sev],
        )
        for sev, (n, lost) in breakdown(repo.findings).items()
        if n
    ]
    guesses, guess_lost = guessed_high(repo.findings)
    guessed = (
        SeverityDeduction(
            severity=Severity.HIGH.value,
            findings=guesses,
            points=guess_lost,
            cap=PER_CHECK_CAP[Severity.HIGH],
            capped=guess_lost < guesses * PENALTY[Severity.HIGH],
        )
        if guesses
        else None
    )
    d = deductions(repo.findings)
    return ScoreBreakdown(
        by_severity=rows,
        guessed_high=guessed,
        high_points=d.high,
        minor_raw=d.minor_raw,
        minor=d.minor,
    )


def _hosting(repo: RepoResult) -> HostingOut | None:
    info = repo.forge_info
    if "ci" not in info:  # jen po online skenu s připojeným hostingem
        return None

    def num(key: str) -> int | None:
        value = info.get(key)
        return value if isinstance(value, int) and not isinstance(value, bool) else None

    protected = info.get("protected")
    default = info.get("default_branch")
    return HostingOut(
        ci=_safe(str(info["ci"]), 40) if info.get("ci") is not None else None,
        ci_number=num("ci_number"),
        protected=protected if isinstance(protected, bool) else None,
        alerts=num("alerts"),
        open_prs=num("open_items"),
        default_branch=_safe(default, 200) if isinstance(default, str) else None,
    )


def _details(d: RepoDetails) -> DetailsOut:
    out = DetailsOut.model_validate(d.model_dump())
    out.license = _safe(d.license, 100) or None
    out.last_tag = _safe(d.last_tag, 200) or None
    out.forge_description = _safe(d.forge_description, 300) or None
    out.forge_topics = [_safe(t, 60) for t in d.forge_topics[:MAX_DATA_ITEMS]]
    out.languages = out.languages[:MAX_DATA_ITEMS]
    out.ecosystems = out.ecosystems[:MAX_DATA_ITEMS]
    for author in out.top_authors:
        author.name = _safe(author.name, 100)
    return out


def _iso(value: datetime | None) -> str | None:
    return value.isoformat() if value else None


def _finding(repo: RepoResult, f: Finding) -> FindingOut:
    where = f.location.render()
    verdict = f.data.get(LIVENESS_KEY)
    return FindingOut(
        repo=repo.name,
        check_id=f.check_id,
        severity=f.severity.value,
        confidence=f.confidence.value,
        category=f.category.value,
        title=_text(f.title, 200),
        message=_text(f.message),
        location=_text(where, 300) or None,
        snippet=_text(f.snippet, 200) or None,
        fixable=f.fixable,
        fingerprint=f.fingerprint(repo.name),
        kind=_text(f.kind, 100) or None,
        path=_text(f.location.path, 300) or None,
        line=f.location.line,
        commit=f.location.commit,
        commit_date=_iso(f.location.commit_date),
        data=_safe_data(f.data),
        liveness=verdict if verdict in ("live", "dead", "unknown") else None,
    )


def _group(repo: RepoResult, members: list[Finding]) -> GroupOut:
    first = members[0]
    return GroupOut(
        id=first.check_id,
        kind=_text(first.kind, 100) or None,
        title=_text(first.title, 200),
        severity=max((f.severity for f in members), key=lambda s: s.rank).value,
        count=len(members),
        fingerprints=[f.fingerprint(repo.name) for f in members[:MAX_DATA_ITEMS]],
    )


def _sev(value: str | None) -> Severity | None:
    return Severity.parse(value) if value else None


class RepoDoctorTools:
    """Logika nástrojů nezávislá na MCP (testovatelná přímo)."""

    def __init__(
        self,
        config: Config,
        *,
        load: Callable[[], ScanResult | None] = history.load_last_scan,
        save: Callable[[ScanResult], object] | None = history.save_last_scan,
        store: ConfigStore | None = None,
        watch: bool = False,
        scan_history: Callable[[], list[history.HistoryEntry]] = history.entries,
    ) -> None:
        self._config = config
        self._store = store
        self._load = load
        self._save = save
        self._history = scan_history
        self._result: ScanResult | None = None
        # watch: dlouho běžící server hlídá změny souborů, které mezitím udělala aplikace (TUI)
        self._watch = watch
        self._config_stamp = self._stamp(store.path) if watch and store else None
        self._result_stamp: tuple[int, int] | None = None

    @staticmethod
    def _stamp(file: Path) -> tuple[int, int] | None:
        try:
            st = file.stat()
        except OSError:
            return None
        return (st.st_mtime_ns, st.st_size)

    @property
    def config(self) -> Config:
        """Aktuální nastavení; změnil-li `config.toml` někdo jiný (TUI), načte se znovu."""
        if self._watch and self._store is not None:
            stamp = self._stamp(self._store.path)
            if stamp != self._config_stamp:
                self._config_stamp = stamp
                # neplatný soubor (rozepsaná úprava) = zůstane poslední platné nastavení
                with contextlib.suppress(ConfigError):
                    self._config = self._store.load()
        return self._config

    @config.setter
    def config(self, value: Config) -> None:
        self._config = value
        if self._watch and self._store is not None:
            self._config_stamp = self._stamp(self._store.path)

    # -- data
    def result(self) -> ScanResult | None:
        if self._watch:
            stamp = self._stamp(paths.last_scan_file())
            if stamp != self._result_stamp:
                self._result_stamp = stamp
                self._result = self._load()
        if self._result is None:
            self._result = self._load()
        return self._result

    def _require(self) -> ScanResult:
        result = self.result()
        if result is None:
            raise ValueError("No scan result yet – call the `scan` tool first.")
        return result

    def _under_roots(self, path: str | Path) -> bool:
        """Je cesta ve sledované složce (nebo je to ta složka)? Symlinky se rozbalí."""
        target = Path(path).expanduser().resolve()
        return any(
            target.is_relative_to(root.expanded.resolve())
            for root in self.config.roots
            if root.enabled
        )

    def _visible(self) -> list[RepoResult]:
        repos = list(self._require().repos)
        if self.config.mcp.restrict_to_roots:
            # repa jen z hostingu jsou kopie v mezipaměti (mimo složky), čtení je v pořádku
            repos = [r for r in repos if r.hosting_only or self._under_roots(r.path)]
        return repos

    def _repo(self, repo: str) -> RepoResult:
        matches = [r for r in self._visible() if repo in (r.name, r.path)]
        if not matches:
            raise ValueError(f"Unknown repository {repo!r} – use `list_repos` to see names.")
        if len(matches) > 1:
            raise ValueError(f"Repository name {repo!r} is ambiguous – pass the full path.")
        return matches[0]

    # -- nástroje
    def list_repos(
        self,
        root: str | None = None,
        state: StateFilter = "all",
        min_score: int | None = None,
        max_score: int | None = None,
        offset: int = 0,
        limit: int = 25,
    ) -> RepoList:
        repos = self._visible()
        if root:
            repos = [
                r for r in repos if r.root == root or r.path.startswith(root.rstrip("/") + "/")
            ]
        checks: dict[str, Callable[[RepoResult], bool]] = {
            "all": lambda r: True,
            "problems": lambda r: bool(r.findings),
            "clean": lambda r: not r.findings,
            "dirty": lambda r: r.state.uncommitted > 0,
            "unpushed": lambda r: r.state.unpushed > 0,
            "unchecked": lambda r: r.score is None,
            "no_remote": lambda r: not r.remotes and not r.hosting_only,
            "hosting_only": lambda r: r.hosting_only,
            "incomplete": _incomplete,
        }
        repos = [r for r in repos if checks[state](r)]
        if min_score is not None:
            repos = [r for r in repos if r.score is not None and r.score >= min_score]
        if max_score is not None:
            repos = [r for r in repos if r.score is not None and r.score <= max_score]
        repos.sort(key=lambda r: (101 if r.score is None else r.score, r.name))
        page = _page(len(repos), offset, limit)
        items = repos[page.offset : page.offset + page.limit]
        return RepoList(page=page, repos=[_summary(r) for r in items])

    def repo_status(self, repo: str) -> RepoStatus:
        r = self._repo(repo)
        s = r.state
        return RepoStatus(
            name=r.name,
            path=r.path,
            branch=s.branch,
            detached=s.detached,
            head=s.head,
            default_branch=s.default_branch,
            uncommitted=s.uncommitted,
            unpushed=s.unpushed,
            last_commit=s.last_commit.isoformat() if s.last_commit else None,
            untrusted_owner=r.untrusted_owner,
            hosting_only=r.hosting_only,
            remotes=[
                RemoteSummary(
                    name=m.name,
                    url=_text(m.url, 300),
                    forge=m.forge,
                    host=m.host,
                    owner_path=_text(m.owner_path, 300) or None,
                )
                for m in r.remotes
            ],
            errors={k: _text(v, 300) for k, v in r.errors.items()},
            forge=r.forge,
            visibility=r.visibility,
            archived=r.archived,
            web_url=_text(r.web_url, 300) or None,
            commit_count=s.commit_count,
            pulse_30d=list(s.pulse),
            sync=self._sync_state(r),
            fix_branch=self._fix_branch_state(r),
        )

    def _local_repo(self, r: RepoResult) -> Path | None:
        """Lokální klon, ze kterého jde číst stav gitu (ne kopie z hostingu, ne cizí repo)."""
        if r.hosting_only or r.untrusted_owner:
            return None
        path = Path(r.path)
        return path if (path / ".git").exists() else None

    def _sync_state(self, r: RepoResult) -> SyncOut | None:
        path = self._local_repo(r)
        if path is None:
            return None
        st = sync.status(path)  # bez fetch: jen místní refy
        return SyncOut(
            state=st.state,
            upstream=_text(st.upstream, 200) or None,
            ahead=st.ahead,
            behind=st.behind,
            dirty=st.dirty,
            can_fast_forward=st.can_fast_forward,
            reason=_text(st.reason, 300) or None,
        )

    def _fix_branch_state(self, r: RepoResult) -> FixBranchOut | None:
        path = self._local_repo(r)
        if path is None:
            return None
        try:
            st = publish.local_status(Git(path), self.config)
        except (GitError, OSError) as err:
            return FixBranchOut(note=_text(str(err), 300))
        return FixBranchOut(
            branch=st.branch,
            default_branch=st.default,
            remote=st.remote,
            pushed=st.pushed,
            commits=[
                CommitOut(sha=c.short, subject=_safe(c.subject, 200))
                for c in st.commits[:MAX_DATA_ITEMS]
            ],
            can_merge_local=st.can_merge_local,
            merge_local_note=_text(st.merge_local_note, 300),
            no_remote=st.no_remote,
            default_ahead=st.default_ahead,
            note=_text(st.local_note or st.hosting_note, 300),
        )

    def repo_card(self, repo: str) -> RepoCard:
        r = self._repo(repo)
        hosting = _hosting(r)
        note = None
        if hosting is None:
            note = _text(r.skipped.get("forge-ci-failing") or "no hosting data in the scan", 300)
        return RepoCard(
            name=r.name,
            path=r.path,
            score=r.score,
            band=band(r).value,
            counts={s.value: n for s, n in r.counts().items()},
            score_breakdown=_score_breakdown(r),
            hosting=hosting,
            hosting_note=note,
            details=_details(r.details),
            allowlisted=r.allowlisted,
            hidden_fakes=r.hidden_fakes,
            skipped={k: _text(v, 300) for k, v in r.skipped.items()},
            errors={k: _text(v, 300) for k, v in r.errors.items()},
        )

    def repo_findings(
        self,
        repo: str,
        min_severity: str | None = None,
        category: str | None = None,
        offset: int = 0,
        limit: int = 25,
    ) -> FindingList:
        r = self._repo(repo)
        out = self._findings([(r, f) for f in r.findings], min_severity, category, offset, limit)
        matching = self._filter([(r, f) for f in r.findings], min_severity, category)
        grouped = finding_groups(self._sorted(matching))
        out.groups = [_group(r, list(g.findings)) for g in grouped[:MAX_LIMIT]]
        return out

    def search_findings(
        self,
        check_id: str | None = None,
        text: str | None = None,
        min_severity: str | None = None,
        category: str | None = None,
        offset: int = 0,
        limit: int = 25,
    ) -> FindingList:
        pairs = [(r, f) for r in self._visible() for f in r.findings]
        if check_id:
            pairs = [(r, f) for r, f in pairs if f.check_id == check_id]
        if text:
            q = text.lower()
            pairs = [
                (r, f)
                for r, f in pairs
                if q in f.message.lower() or q in f.title.lower() or q in r.name.lower()
            ]
        return self._findings(pairs, min_severity, category, offset, limit)

    @staticmethod
    def _filter(
        pairs: list[tuple[RepoResult, Finding]], min_severity: str | None, category: str | None
    ) -> list[tuple[RepoResult, Finding]]:
        sev = _sev(min_severity)
        if sev is not None:
            pairs = [(r, f) for r, f in pairs if f.severity.rank >= sev.rank]
        if category:
            cat = Category(category.lower())
            pairs = [(r, f) for r, f in pairs if f.category is cat]
        return pairs

    @staticmethod
    def _sorted(pairs: list[tuple[RepoResult, Finding]]) -> list[Finding]:
        """Pořadí jako `findings` (od nejzávažnějšího, pak podle kontroly)."""
        return [f for _r, f in sorted(pairs, key=lambda p: (-p[1].severity.rank, p[1].check_id))]

    def _findings(
        self,
        pairs: list[tuple[RepoResult, Finding]],
        min_severity: str | None,
        category: str | None,
        offset: int,
        limit: int,
    ) -> FindingList:
        pairs = self._filter(pairs, min_severity, category)
        pairs.sort(key=lambda p: (-p[1].severity.rank, p[0].name, p[1].check_id))
        page = _page(len(pairs), offset, limit)
        items = pairs[page.offset : page.offset + page.limit]
        return FindingList(page=page, findings=[_finding(r, f) for r, f in items])

    def last_scan_summary(self) -> ScanSummaryOut:
        result = self.result()
        if result is None:
            return ScanSummaryOut(available=False)
        visible = self._visible()
        s = ScanResult(repos=visible).summary(self.config.limits.no_pulse_days)
        warnings = [_text(w, 300) for w in result.warnings[:20]]
        delta, since, until = self._delta()
        # texty nálezů jsou v jazyce skenu (psát ho mohlo TUI nebo plánovaný sken v jiném jazyce)
        current = i18n.language()
        if result.language and result.language != current:
            warnings.insert(
                0,
                f"Finding texts are in '{result.language}' (language of the saved scan); "
                f"call the `scan` tool to get them in '{current}'.",
            )
        return ScanSummaryOut(
            available=True,
            language=result.language or None,
            finished_at=(result.finished_at or result.started_at).isoformat(),
            offline=result.offline,
            repos=s.repos,
            high=s.by_severity[Severity.HIGH],
            medium=s.by_severity[Severity.MEDIUM],
            low=s.by_severity[Severity.LOW],
            health=s.health,
            warnings=warnings,
            started_at=result.started_at.isoformat(),
            cancelled=result.cancelled,
            tool_version=result.tool_version or None,
            no_pulse=s.no_pulse,
            unchecked=sum(1 for r in visible if r.score is None),
            incomplete=sum(1 for r in visible if _incomplete(r)),
            allowlisted=sum(r.allowlisted for r in visible),
            hosting_issues={
                _text(name, 100): [_safe(i, 300) for i in items[:20]]
                for name, items in list(result.hosting_issues.items())[:20]
            },
            delta=delta,
            delta_from=since,
            delta_to=until,
        )

    def _delta(self) -> tuple[dict[str, int], str | None, str | None]:
        """Změna mezi posledními dvěma zaznamenanými skeny (panel „Od včerejška“ v aplikaci).

        Historie má jen součty za všechna repa. Když server vidí jen část rep
        (`restrict_to_roots`), rozdíl by prozradil pohyb v repech mimo rozsah – proto se nevrací."""
        current_result = self.result()
        if current_result is not None and len(self._visible()) != len(current_result.repos):
            return {}, None, None
        try:
            items = self._history()
        except OSError:
            return {}, None, None
        if len(items) < 2:
            return {}, None, None
        previous, current = items[-2], items[-1]
        return history.delta(current, previous), previous.ts.isoformat(), current.ts.isoformat()

    async def scan(self, repo: str | None = None, timeout_s: float = 120.0) -> ScanSummaryOut:
        from repo_doctor.discovery import DiscoveredRepo
        from repo_doctor.scanner import Scanner, ScanOptions

        offline = not self.config.mcp.network
        scanner = Scanner(self.config, ScanOptions(offline=offline, fetch=False))
        targets: list[DiscoveredRepo] | None = None
        roots: list[RootConfig] | None = None
        if repo:
            current = self.result()
            known = next(
                (r for r in (current.repos if current else []) if repo in (r.name, r.path)),
                None,
            )
            path = Path(known.path if known else repo).expanduser()
            if self.config.mcp.restrict_to_roots and not self._under_roots(path):
                raise ValueError(
                    f"{repo!r} is outside the watched folders. Add its folder in "
                    "repo-doctor first, or turn off [mcp] restrict_to_roots."
                )
            if not (path / ".git").exists():
                raise ValueError(
                    f"{repo!r} is not a known repository or a path to a git repository."
                )
            targets = [
                DiscoveredRepo(
                    path=path.resolve(),
                    root=known.root if known else str(path.parent),
                    display=str(path),
                )
            ]
            roots = []
        timeout_s = max(1.0, min(timeout_s, 1800.0))
        try:
            fresh = await asyncio.wait_for(scanner.run(roots, targets), timeout_s)
        except TimeoutError as err:
            scanner.cancel()
            raise ValueError(f"Scan did not finish within {timeout_s:.0f} s.") from err
        current = self.result()
        if repo and current is not None:
            updated = {r.path: r for r in fresh.repos}
            current.repos = [updated.pop(r.path, r) for r in current.repos] + list(updated.values())
            fresh = current
        self._result = fresh
        self._persist(fresh)
        return self.last_scan_summary()

    def _persist(self, result: ScanResult) -> None:
        if self._save is None:
            return
        self._save(result)
        if self._watch:
            self._result_stamp = self._stamp(paths.last_scan_file())

    def explain_check(self, check_id: str) -> CheckExplanation:
        check = next((c for c in all_checks() if c.id == check_id), None)
        doc = checkdocs.load(check_id)
        if check is None or doc is None:
            ids = ", ".join(sorted(c.id for c in all_checks()))
            raise ValueError(f"Unknown check {check_id!r}. Known checks: {ids}")
        return CheckExplanation(
            check_id=check.id,
            title=check.title,
            severity=check.severity.value,
            category=check.category.value,
            text=doc.text,
        )

    def allowlist_entries(
        self,
        check_id: str | None = None,
        kind: str | None = None,
        offset: int = 0,
        limit: int = 25,
    ) -> AllowlistOut:
        entries = list(self.config.allowlist)
        if self.config.mcp.restrict_to_roots:
            # záznam pro konkrétní repo jen tehdy, když je repo vidět; obecné (bez repa) vždy
            result = self.result()
            names = {r.name for r in self._visible()} if result is not None else set()
            entries = [e for e in entries if e.repo is None or e.repo in names]
        stats = allow_stats(entries)
        if check_id:
            entries = [e for e in entries if e.check == check_id]
        if kind:
            wanted = None if kind == "none" else kind
            entries = [e for e in entries if e.kind == wanted]
        page = _page(len(entries), offset, limit)
        items = entries[page.offset : page.offset + page.limit]
        return AllowlistOut(
            page=page,
            entries=[
                AllowEntryOut(
                    fingerprint=e.hash,
                    check=e.check,
                    repo=_text(e.repo, 200) or None,
                    kind=e.kind,
                    reason=_safe(e.reason, 200),
                )
                for e in items
            ],
            stats=AllowStatsOut(
                total=stats.total,
                by_kind={(k or "none"): n for k, n in stats.by_kind.items()},
                noisy=[NoisyCheck(check=c, count=n) for c, n in stats.noisy[:20]],
            ),
        )

    def setup_overview(self) -> SetupOut:
        from repo_doctor import tools as ext_tools
        from repo_doctor.masking import redact_url_credentials

        cfg = self.config
        result = self.result()
        issues = result.hosting_issues if result is not None else {}
        out_tools = []
        for st in ext_tools.status():
            source = "missing" if st.path is None else "downloaded" if st.downloaded else "system"
            out_tools.append(
                ToolOut(
                    id=st.tool.id,
                    binary=st.tool.binary,
                    purpose=_text(st.tool.purpose, 200),
                    installed=st.installed,
                    source=source,
                    version=st.version,
                    outdated=st.outdated,
                )
            )
        return SetupOut(
            roots=[
                RootOut(
                    path=r.path,
                    enabled=r.enabled,
                    depth=r.depth,
                    exclude=[_text(x, 200) for x in r.exclude[:MAX_DATA_ITEMS]],
                    follow_symlinks=r.follow_symlinks,
                )
                for r in cfg.roots
            ],
            hostings=[
                HostingConfigOut(
                    name=f.name,
                    type=f.type,
                    url=_text(redact_url_credentials(f.url), 300) if f.url else None,
                    user=_safe(f.user, 100) or None,
                    org=_safe(f.org, 100) or None,
                    enabled=f.enabled,
                    token_source=f.token_source,
                    clone_protocol=f.clone_protocol,
                    scan_remote=f.scan_remote,
                    issues=[_safe(i, 300) for i in issues.get(f.name, [])[:20]],
                )
                for f in cfg.forges
            ],
            tools=out_tools,
            mcp=MCPSettingsOut(
                network=cfg.mcp.network,
                restrict_to_roots=cfg.mcp.restrict_to_roots,
                writes=list(cfg.mcp.writes),
            ),
        )

    # -- zápisy (každý jde zapnout zvlášť v `[mcp] writes`; bez confirm=true jen náhled)
    def _write_target(self, action: MCPWrite, repo: str) -> RepoResult:
        if action not in self.config.mcp.writes:
            raise ValueError(
                f"The write action {action!r} is disabled. The user can enable it in "
                "repo-doctor Settings (MCP) or in `[mcp] writes`."
            )
        r = self._repo(repo)
        if r.hosting_only:
            raise ValueError(
                f"{repo!r} exists only on the hosting (scanned from a cached copy); "
                "clone it into a watched folder to change it."
            )
        if not self._under_roots(r.path):  # zápis nikdy mimo sledované složky
            raise ValueError(f"{repo!r} is outside the watched folders; refusing to change it.")
        return r

    def _repo_context(self, r: RepoResult) -> RepoContext:
        path = Path(r.path)
        config = self.config
        with contextlib.suppress(ConfigError):
            config = effective_for_repo(config, load_repo_overrides(path))
        return RepoContext(
            path=path, name=r.name, root=r.root, config=config, git=Git(path), offline=True
        )

    def fix_branch(
        self, repo: str, check_ids: list[str] | None = None, confirm: bool = False
    ) -> WriteOut:
        r = self._write_target("fix_branch", repo)
        ctx = self._repo_context(r)
        try:
            planned = fixes.plan_all(ctx, [f for f in r.findings if f.fixable])
            patches = planned.patches
        except (GitError, OSError) as err:
            raise ValueError(f"Fixes cannot be prepared: {_text(str(err), 300)}") from err
        selected: list[Patch] = []
        for patch in patches:  # od každé kontroly první varianta, jako výchozí volba v TUI
            if (not check_ids or patch.check_id in check_ids) and all(
                patch.check_id != p.check_id for p in selected
            ):
                selected.append(patch)
        if not selected:
            blocked = [
                f"{b.check_id}: {'; '.join(b.reasons)}"
                for b in planned.blocked
                if not check_ids or b.check_id in check_ids
            ]
            if blocked:  # opravitelné nálezy, jejichž oprava nejde udělat (#201)
                raise ValueError(_text("No fix can be made: " + " | ".join(blocked), 600))
            raise ValueError("No automatically fixable findings match (see `repo_findings`).")
        ids = ", ".join(p.check_id for p in selected)
        preview = _text(_safe_diff(fixes.preview(ctx.git, selected)), MAX_PREVIEW)
        if not confirm:
            return WriteOut(
                action="fix_branch",
                applied=False,
                summary=f"Would apply fixes for: {ids}. Nothing changed; use confirm=true.",
                preview=preview,
            )
        try:
            result = fixes.apply(ctx.git, selected)
        except (fixes.FixRefused, GitError) as err:
            raise ValueError(_text(str(err), 400)) from err
        return WriteOut(
            action="fix_branch",
            applied=True,
            summary=f"Fixes applied: {ids}. Nothing was pushed."
            + (
                " Unchanged (already fine): " + ", ".join(c for c, _t in result.unchanged) + "."
                if result.unchanged
                else ""
            ),
            preview=preview,
            branch=result.branch,
        )

    def allowlist_add(
        self, repo: str, fingerprint: str, reason: str, confirm: bool = False
    ) -> WriteOut:
        r = self._write_target("allowlist", repo)
        finding = next((f for f in r.findings if f.fingerprint(r.name) == fingerprint), None)
        if finding is None:
            raise ValueError("Unknown fingerprint – take it from `repo_findings`.")
        if finding.category is Category.SECURITY:
            # allowlist umlčí i pre-push hlídače, takže by šel řetězem obejít (allowlist → publish)
            raise ValueError(
                "Security findings can't be allowlisted over MCP – the user decides that "
                "in the repo-doctor app (finding card, key a)."
            )
        reason = _text(reason.strip(), 200)
        if not reason:
            raise ValueError("A reason is required.")
        summary = f"Would hide {finding.check_id} in {r.name} (reason: {reason})."
        if not confirm:
            return WriteOut(
                action="allowlist", applied=False, summary=summary + " Use confirm=true."
            )
        store = self._store or ConfigStore()
        try:
            # vždy znovu z disku: TUI nebo editor mohl config.toml mezitím změnit (a zápisy vypnout)
            fresh = store.load()
            if "allowlist" not in fresh.mcp.writes:
                raise ValueError(
                    "The write action 'allowlist' was disabled in the meantime (Settings → MCP)."
                )
            saved = store.add_allow(
                AllowEntry(hash=fingerprint, reason=reason, check=finding.check_id, repo=r.name)
            )
            self.config = self.config.model_copy(update={"allowlist": saved.allowlist})
        except ConfigError as err:
            raise ValueError(_text(str(err), 300)) from err
        r.findings = [f for f in r.findings if f.fingerprint(r.name) != fingerprint]
        r.allowlisted += 1
        if self._result is not None:
            self._persist(self._result)
        return WriteOut(action="allowlist", applied=True, summary=summary.replace("Would", "Did"))

    def sync_ff(self, repo: str, confirm: bool = False) -> WriteOut:
        r = self._write_target("sync", repo)
        path = Path(r.path)
        st = sync.status(path)  # bez fetch: jen to, co už je staženo
        if not st.can_fast_forward:
            raise ValueError(
                _text(st.reason or f"Nothing to fast-forward (state: {st.state}).", 300)
            )
        files = ", ".join(st.files[:20])
        summary = f"Fast-forward of {st.branch} by {st.behind} commit(s)."
        if st.kept:
            # oprava env-committed: git by soubor smazal, sync ho vrátí z původního commitu (#198)
            summary += f" Kept on disk although no longer tracked: {', '.join(st.kept[:10])}."
        if not confirm:
            return WriteOut(
                action="sync",
                applied=False,
                summary=summary + " Nothing changed; use confirm=true.",
                preview=_text(f"Changes files: {files}", MAX_PREVIEW),
            )
        result = sync.fast_forward([path])
        if result.skipped:
            raise ValueError(_text(result.skipped[0][1], 300))
        restored = [f for _p, files in result.restored for f in files]
        if restored:
            summary += f" Restored on disk: {', '.join(restored[:10])}."
        return WriteOut(
            action="sync",
            applied=True,
            summary=summary + " Nothing was pushed.",
            branch=st.branch,
        )

    async def publish_fix(
        self, repo: str, branch: str | None = None, confirm: bool = False
    ) -> WriteOut:
        r = self._write_target("publish", repo)
        git = Git(Path(r.path))
        try:
            plan = await asyncio.to_thread(publish.plan_push, git, self.config, branch)
            lines = [f"{c.short} {c.subject}" for c in plan.commits]
            preview = _text(
                f"push {plan.branch} -> {plan.remote} ({plan.remote_url})\n" + "\n".join(lines),
                MAX_PREVIEW,
            )
            if not confirm:
                return WriteOut(
                    action="publish",
                    applied=False,
                    summary="Would push the fix branch and open a PR/MR. Use confirm=true.",
                    preview=preview,
                    branch=plan.branch,
                )
            await asyncio.to_thread(publish.apply_push, git, plan, self.config)
            try:
                url = await self._open_pr(git, plan.branch)
            except publish.PublishRefused as err:
                return WriteOut(
                    action="publish",
                    applied=True,
                    summary=f"Branch pushed, but the PR was not created: {_text(str(err), 300)}",
                    preview=preview,
                    branch=plan.branch,
                )
        except publish.PublishRefused as err:
            raise ValueError(_text(str(err), 500)) from err
        return WriteOut(
            action="publish",
            applied=True,
            summary="Branch pushed and PR/MR created. Nothing was merged.",
            preview=preview,
            branch=plan.branch,
            pull_request=url,
        )

    async def _open_pr(self, git: Git, branch: str) -> str:
        async def work(hosting: publish.Hosting) -> str:
            pr_plan = await publish.plan_pr(git, hosting, self.config, branch)
            pr = await publish.apply_pr(git, hosting, self.config, pr_plan)
            return pr.url

        return await publish.with_hosting(git, self.config, work)


# ------------------------------------------------------------------ MCP vrstva
INSTRUCTIONS = """\
repo-doctor audits the user's local git repositories (secrets, hygiene, git state, hosting).
It only sees repositories under the folders the user watches. By default this server is
read-only: it never modifies repositories, never fetches or clones, and runs offline unless
the user enabled `[mcp] network = true`. Secrets and e-mail addresses are always masked.
Start with `last_scan_summary`; if no scan is available, call `scan`. Then use `list_repos`,
`repo_findings` (findings with location, data, confidence and groups), `repo_status` (git state,
ahead/behind, fix branch), `repo_card` (score breakdown, hosting data, code and history
statistics) and `explain_check`. `allowlist_entries` lists hidden findings with their reasons,
`setup_overview` the watched folders, hostings (never tokens) and optional tools.
"""

WRITE_INSTRUCTIONS = """\
The user also enabled these write tools: {tools}. Each one only previews what it would do
until you call it again with confirm=true – show the preview to the user first and ask.
Writes never force-push, never merge and never touch uncommitted work.
"""


def build_server(tools: RepoDoctorTools) -> MCPServer:
    from mcp.server.mcpserver import MCPServer
    from mcp_types import ToolAnnotations

    writes = tools.config.mcp.writes
    names = {
        "fix_branch": "fix_branch",
        "allowlist": "allowlist_add",
        "sync": "sync_ff",
        "publish": "publish_fix",
    }
    instructions = INSTRUCTIONS
    if writes:
        instructions += WRITE_INSTRUCTIONS.format(tools=", ".join(names[w] for w in writes))
    server = MCPServer(name="repo-doctor", version=__version__, instructions=instructions)
    ro = ToolAnnotations(readOnlyHint=True, destructiveHint=False, openWorldHint=False)
    wr = ToolAnnotations(readOnlyHint=False, destructiveHint=False, openWorldHint=False)

    @server.tool(annotations=ro)
    def list_repos(
        root: str | None = None,
        state: StateFilter = "all",
        min_score: int | None = None,
        max_score: int | None = None,
        offset: int = 0,
        limit: int = 25,
    ) -> RepoList:
        """List scanned repositories, worst score first.

        Filters: `root` (a watched folder as configured, or a path prefix), `state`
        (all | problems | clean | dirty | unpushed | unchecked | no_remote | hosting_only |
        incomplete), `min_score` / `max_score`.
        Paged with `offset` and `limit` (max 100); follow `page.next_offset`.

        Example: list_repos(state="problems", max_score=60)
        """
        return tools.list_repos(root, state, min_score, max_score, offset, limit)

    @server.tool(annotations=ro)
    def repo_status(repo: str) -> RepoStatus:
        """Git state of one repository: branch, HEAD, uncommitted and unpushed changes,
        remotes (without credentials), scan errors and the 30-day commit pulse from the last
        scan; `sync` (ahead/behind the upstream) and `fix_branch` (publishing state of the
        repo-doctor fix branch) are read now from local refs – no fetch, no network.

        `repo` is the repository name or its full path.
        Example: repo_status(repo="api-gateway")
        """
        return tools.repo_status(repo)

    @server.tool(annotations=ro)
    def repo_card(repo: str) -> RepoCard:
        """The repository card: score, band and how the score is composed (deductions per
        severity with per-check caps), hosting data (CI, branch protection, alerts, open PRs),
        languages, size, dependencies, history and hosting statistics, allowlisted and
        skipped checks. All from the last scan.

        Example: repo_card(repo="api-gateway")
        """
        return tools.repo_card(repo)

    @server.tool(annotations=ro)
    def repo_findings(
        repo: str,
        min_severity: str | None = None,
        category: str | None = None,
        offset: int = 0,
        limit: int = 25,
    ) -> FindingList:
        """Findings of one repository, most severe first. Secrets and e-mails are masked.
        Each finding has its confidence, rule (`kind`), location and check `data`, plus the
        result of a token check the user ran in the app; `groups` lists findings of the same
        check and rule.

        `min_severity`: high | medium | low. `category`: security | maintenance | git | forge.
        Example: repo_findings(repo="infra-notes", min_severity="high")
        """
        return tools.repo_findings(repo, min_severity, category, offset, limit)

    @server.tool(annotations=ro)
    def search_findings(
        check_id: str | None = None,
        text: str | None = None,
        min_severity: str | None = None,
        category: str | None = None,
        offset: int = 0,
        limit: int = 25,
    ) -> FindingList:
        """Search findings across all repositories by check id and/or text.

        Example: search_findings(check_id="secrets-history")
        Example: search_findings(text="Dockerfile", min_severity="medium")
        """
        return tools.search_findings(check_id, text, min_severity, category, offset, limit)

    @server.tool(annotations=ro)
    def last_scan_summary() -> ScanSummaryOut:
        """Summary of the last scan: time, repo count, findings by severity, overall health,
        unchecked and incomplete repos, hosting problems and the change between the last two
        recorded scans (`delta`).

        `available` is false when no scan has been run yet – call `scan` then.
        """
        return tools.last_scan_summary()

    @server.tool(annotations=ro)
    def allowlist_entries(
        check_id: str | None = None,
        kind: str | None = None,
        offset: int = 0,
        limit: int = 25,
    ) -> AllowlistOut:
        """Allowlist (findings the user hid) with the kind of reason and statistics of the
        checks most often hidden as false positives. Entries of repositories outside the
        watched folders are left out.

        `kind`: false_positive | accepted_risk | test_data | none.
        Example: allowlist_entries(kind="false_positive")
        """
        return tools.allowlist_entries(check_id, kind, offset, limit)

    @server.tool(annotations=ro)
    def setup_overview() -> SetupOut:
        """Watched folders, connected hostings (type, URL, where the token comes from – never
        the token), optional external tools and what this MCP server may do.

        Example: setup_overview()
        """
        return tools.setup_overview()

    @server.tool(
        annotations=ToolAnnotations(readOnlyHint=True, destructiveHint=False, idempotentHint=True)
    )
    async def scan(repo: str | None = None, timeout_s: float = 120.0) -> ScanSummaryOut:
        """Run a fresh scan of all watched folders, or of one repository (`repo` = name or
        path). Offline unless `[mcp] network = true`. Never fetches, fixes or changes repos;
        only repo-doctor's own cache is updated. Stops after `timeout_s` seconds.

        Example: scan(repo="api-gateway", timeout_s=60)
        """
        return await tools.scan(repo, timeout_s)

    @server.tool(annotations=ro)
    def explain_check(check_id: str) -> CheckExplanation:
        """Documentation of a check: what it detects, why it matters and how to fix it
        (Markdown, in the server's language: Czech or English).

        Example: explain_check(check_id="secrets-history")
        """
        return tools.explain_check(check_id)

    if "fix_branch" in writes:

        @server.tool(annotations=wr)
        def fix_branch(
            repo: str, check_ids: list[str] | None = None, confirm: bool = False
        ) -> WriteOut:
            """WRITE. Apply automatic fixes of a repository into a NEW branch
            `repo-doctor/fixes-<date>` (working tree, index and current branch stay untouched;
            nothing is pushed). Without `confirm=true` it only returns the diff.

            `check_ids` limits the fixes (default: all fixable findings). The repo must have
            no uncommitted changes. Some fixes also edit `.git/config` or hooks locally.
            Example: fix_branch(repo="api-gateway", check_ids=["env-committed"])
            """
            return tools.fix_branch(repo, check_ids, confirm)

    if "allowlist" in writes:

        @server.tool(annotations=wr)
        def allowlist_add(
            repo: str, fingerprint: str, reason: str, confirm: bool = False
        ) -> WriteOut:
            """WRITE. Hide one finding by adding it to repo-doctor's allowlist (config.toml
            only; the repository is not touched). Use the `fingerprint` from `repo_findings`
            and a short `reason`. Without `confirm=true` it only previews.

            Example: allowlist_add(repo="infra-notes", fingerprint="0123456789abcdef",
            reason="test fixture", confirm=true)
            """
            return tools.allowlist_add(repo, fingerprint, reason, confirm)

    if "sync" in writes:

        @server.tool(
            annotations=ToolAnnotations(
                readOnlyHint=False, destructiveHint=True, openWorldHint=False
            )
        )
        def sync_ff(repo: str, confirm: bool = False) -> WriteOut:
            """WRITE. Fast-forward a clean, behind repository to its upstream
            (`git merge --ff-only`; never a merge commit, rebase, reset or push). It does
            not fetch, so it only catches up to what is already downloaded. Without
            `confirm=true` it only previews.

            Example: sync_ff(repo="api-gateway", confirm=true)
            """
            return tools.sync_ff(repo, confirm)

    if "publish" in writes:

        @server.tool(
            annotations=ToolAnnotations(
                readOnlyHint=False, destructiveHint=False, openWorldHint=True
            )
        )
        async def publish_fix(
            repo: str, branch: str | None = None, confirm: bool = False
        ) -> WriteOut:
            """WRITE, uses the network. Push the repo-doctor fix branch (default: the newest
            `repo-doctor/fixes-*`) to its remote and open a PR/MR. Never forces, never merges;
            a secret scan runs before the push. Without `confirm=true` it only previews the
            commits that would be sent.

            Example: publish_fix(repo="api-gateway", confirm=true)
            """
            return await tools.publish_fix(repo, branch, confirm)

    return server


def run(config: Config, store: ConfigStore | None = None) -> None:
    store = store or ConfigStore()
    server = build_server(RepoDoctorTools(config, store=store, watch=True))
    asyncio.run(server.run_stdio_async())
