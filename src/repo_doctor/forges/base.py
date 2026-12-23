"""Common interface of git hosts.

Read operations serve the scan. Write operations (`create_pr`, `merge_pr`) are called only by publishing fixes
(`repo_doctor.publish`), always after a preview and confirmation; they never go through the cache.
"""

from __future__ import annotations

import abc
import re
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Any, Literal
from urllib.parse import urlsplit

from repo_doctor.config import ForgeConfig
from repo_doctor.httpclient import ForbiddenError, HttpClient, HttpError, NotFoundError

CIState = Literal["success", "failure", "pending", "none", "unknown"]


@dataclass
class SecurityFeatures:
    """Host security features (GitHub); None = unknown (the token has no admin rights)."""

    secret_scanning: bool | None = None
    push_protection: bool | None = None
    dependabot_alerts: bool | None = None


@dataclass
class BranchRules:
    """Detailed protection of the default branch (classic protection and rulesets combined); None = unknown."""

    required_reviews: int | None = None  # number of required approvals (0 = PR without approval)
    required_checks: bool | None = None
    force_push_blocked: bool | None = None
    deletion_blocked: bool | None = None
    admins_enforced: bool | None = None  # False = admins bypass the rules
    signatures_required: bool | None = None


@dataclass
class ActionsSettings:
    """Host CI settings (GitHub Actions)."""

    default_write: bool | None = None  # default GITHUB_TOKEN write permission
    can_approve_prs: bool | None = None  # workflows may approve PRs
    fork_approval: str | None = None  # approval policy for runs from forks (public repos)


@dataclass
class DeployKey:
    title: str
    read_only: bool


@dataclass
class Webhook:
    """Repo webhook – only scheme and host (the path and query may contain secrets)."""

    scheme: str
    host: str
    ssl_verify: bool | None = None
    has_secret: bool | None = None  # None = the host does not reveal it
    active: bool = True


@dataclass
class Collaborator:
    login: str
    permission: str  # admin / maintain / write


@dataclass
class SecuritySettings:
    """Repo security settings on the host. `skipped`: part → reason why it is missing."""

    rules: BranchRules | None = None
    tags_protected: bool | None = None
    features: SecurityFeatures | None = None
    actions: ActionsSettings | None = None
    deploy_keys: list[DeployKey] | None = None
    webhooks: list[Webhook] | None = None
    collaborators: list[Collaborator] | None = None  # outside collaborators with write permission
    skipped: dict[str, str] = field(default_factory=dict)


# parts of SecuritySettings (`skipped` keys)
PART_RULES = "rules"
PART_TAGS = "tags"
PART_FEATURES = "features"
PART_ACTIONS = "actions"
PART_KEYS = "deploy_keys"
PART_HOOKS = "webhooks"
PART_COLLABORATORS = "collaborators"


def no_admin_reason() -> str:
    return "the token has no repo admin rights (only admins can see the settings)"


def unsupported_reason(kind: str) -> str:
    return f"the {kind} hosting API does not provide this setting"


def webhook_from_url(url: object, **kw: Any) -> Webhook | None:
    """Webhook from a URL – only the scheme and host are stored, nothing from the path or query."""
    if not isinstance(url, str) or "://" not in url:
        return None
    parts = urlsplit(url)
    return Webhook(parts.scheme.lower(), parts.hostname or "?", **kw)


@dataclass
class ForgeRepo:
    full_name: str  # owner/repo (u GitLabu i s podskupinami)
    default_branch: str | None
    private: bool
    archived: bool = False
    html_url: str = ""
    clone_ssh: str = ""
    clone_https: str = ""
    pushed_at: datetime | None = None
    fork: bool = False
    description: str = ""
    id: str = ""  # internal ID (GitLab)
    stars: int | None = None
    forks: int | None = None
    open_issues: int | None = None  # on GitHub including PRs – the scanner subtracts them
    topics: tuple[str, ...] = ()
    created_at: datetime | None = None
    merge_methods: tuple[str, ...] = ()  # allowed merge methods (merge, squash, rebase)
    size_kb: int | None = None  # repo size according to the host (KB), None = unknown
    # the signed-in user administers the repo (GitHub/Gitea admin, GitLab maintainer+); None = unknown
    admin: bool | None = None
    # GitHub `security_and_analysis` (admins only), GitLab "merge only after a green pipeline"
    features: SecurityFeatures | None = None
    pipeline_required: bool | None = None

    @property
    def name(self) -> str:
        return self.full_name.rsplit("/", 1)[-1]

    @property
    def visibility(self) -> Literal["public", "private"]:
        return "private" if self.private else "public"


@dataclass
class CICheck:
    """One CI check (job, check run or commit status) – for display only."""

    name: str
    state: CIState
    url: str = ""


JobState = Literal["success", "failure", "running", "queued", "skipped", "cancelled"]


@dataclass
class CIStep:
    """CI job step (GitHub Actions only) – for an expanded job in the CI progress view."""

    name: str
    state: JobState
    started: datetime | None = None
    completed: datetime | None = None


@dataclass
class CIJob:
    """CI job for the progress graph: state, time, steps and dependencies (`needs`, by job name)."""

    name: str
    state: JobState
    url: str = ""
    workflow: str = ""  # job group: workflow (GitHub, Gitea), pipeline (GitLab)
    workflow_path: str = ""  # GitHub: workflow file in the repo from which `needs` are read
    stage: str = ""  # GitLab: stage = sloupec grafu
    needs: list[str] = field(default_factory=list)
    steps: list[CIStep] = field(default_factory=list)
    started: datetime | None = None
    completed: datetime | None = None


@dataclass
class CIStatus:
    state: CIState
    ref: str = ""
    number: str = ""
    url: str = ""
    checks: list[CICheck] = field(default_factory=list)  # filled only by `pr_ci`
    jobs: list[CIJob] = field(default_factory=list)  # filled only by `pr_ci` (progress graph)
    note: str = ""  # where the state comes from / why it is missing (e.g. check-runs without permission → Actions runs)


@dataclass
class PullRequest:
    number: int
    title: str
    updated_at: datetime | None
    kind: Literal["pr", "issue"] = "pr"


PRState = Literal["open", "merged", "closed"]


@dataclass
class PullRequestInfo:
    """Pull/merge request created from a fix branch (the state is always read fresh)."""

    number: int
    url: str
    state: PRState
    title: str = ""
    head_branch: str = ""
    base_branch: str = ""
    head_sha: str = ""
    mergeable: bool | None = None  # None = the host is still computing it


@dataclass
class ConnectionReport:
    ok: bool
    user: str | None = None
    repo_count: int | None = None
    scopes: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    error: str | None = None


@dataclass
class ForgeSnapshot:
    """Host data about one repository (loaded up front, checks no longer call the network)."""

    forge: str
    kind: str
    owner_path: str
    repo: ForgeRepo | None = None
    missing_reason: str | None = None
    default_branch_sha: str | None = None
    ci: CIStatus | None = None
    protected: bool | None = None
    alerts: dict[str, int] | None = None
    # alert kinds the API reports as disabled in the repo ("Dependabot alerts are disabled…")
    alerts_off: set[str] = field(default_factory=set)
    open_items: list[PullRequest] = field(default_factory=list)
    security: SecuritySettings | None = None  # only with `deep=True` (settings checks enabled)
    errors: list[str] = field(default_factory=list)


_OWNER_PATH = re.compile(r"[A-Za-z0-9_.-]+(/[A-Za-z0-9_.-]+)+")


def valid_owner_path(owner_path: str) -> bool:
    """`owner/repo` (on GitLab also with subgroups). Prevents sending requests to arbitrary API paths."""
    return bool(_OWNER_PATH.fullmatch(owner_path)) and not any(
        part in {".", ".."} for part in owner_path.split("/")
    )


def opt_int(value: object) -> int | None:
    return value if isinstance(value, int) and not isinstance(value, bool) else None


def sub_dict(value: object, key: str) -> dict[str, Any]:
    """Nested object from a JSON response (`{}` if missing or not an object)."""
    inner = value.get(key) if isinstance(value, dict) else None
    return inner if isinstance(inner, dict) else {}


def int_field(value: object, key: str) -> int:
    got = value.get(key) if isinstance(value, dict) else None
    return got if isinstance(got, int) and not isinstance(got, bool) else 0


def str_tuple(value: object) -> tuple[str, ...]:
    return tuple(str(v) for v in value if isinstance(v, str)) if isinstance(value, list) else ()


def parse_time(value: object) -> datetime | None:
    if not isinstance(value, str) or not value:
        return None
    try:
        dt = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    return dt if dt.tzinfo else dt.replace(tzinfo=UTC)


class Forge(abc.ABC):
    """Base of a host implementation. `client` has the API base URL and authorization set."""

    kind: str = ""
    authenticated: bool = True  # False = no token (writing is not possible)

    def __init__(self, config: ForgeConfig, client: HttpClient) -> None:
        self.config = config
        self.client = client

    @property
    def name(self) -> str:
        return self.config.name

    @abc.abstractmethod
    async def list_repos(self) -> list[ForgeRepo]: ...

    @abc.abstractmethod
    async def get_repo(self, owner_path: str) -> ForgeRepo: ...

    async def default_branch(self, owner_path: str) -> str | None:
        return (await self.get_repo(owner_path)).default_branch

    @abc.abstractmethod
    async def branch_head(self, repo: ForgeRepo, branch: str) -> tuple[str | None, bool | None]:
        """(SHA of the last commit, is it protected?)"""

    @abc.abstractmethod
    async def latest_ci_status(self, repo: ForgeRepo, branch: str, sha: str | None) -> CIStatus: ...

    async def branch_protection(self, repo: ForgeRepo, branch: str) -> bool | None:
        return (await self.branch_head(repo, branch))[1]

    async def security_alerts(
        self, repo: ForgeRepo, off: set[str] | None = None
    ) -> dict[str, int] | None:
        """Open alert counts by kind; kinds disabled in the repo are added to `off`."""
        return None  # the host cannot determine them

    async def security_settings(self, repo: ForgeRepo, branch: str | None) -> SecuritySettings:
        """Repo security settings (branch protection, keys, webhooks…). Missing token permissions
        are recorded in `skipped`, they are not an error."""
        reason = unsupported_reason(self.kind)
        parts = (PART_RULES, PART_TAGS, PART_FEATURES, PART_ACTIONS, PART_KEYS, PART_HOOKS)
        return SecuritySettings(skipped=dict.fromkeys((*parts, PART_COLLABORATORS), reason))

    @abc.abstractmethod
    async def open_prs(self, repo: ForgeRepo) -> list[PullRequest]: ...

    @abc.abstractmethod
    async def find_pr(self, repo: ForgeRepo, head: str) -> PullRequestInfo | None:
        """Newest PR/MR from the branch `head` (open, merged or closed), otherwise None."""

    @abc.abstractmethod
    async def get_pr(self, repo: ForgeRepo, number: int) -> PullRequestInfo: ...

    @abc.abstractmethod
    async def create_pr(
        self, repo: ForgeRepo, *, head: str, base: str, title: str, body: str
    ) -> PullRequestInfo: ...

    @abc.abstractmethod
    async def pr_ci(self, repo: ForgeRepo, pr: PullRequestInfo) -> CIStatus:
        """CI state for the last commit of the PR (not for the default branch)."""

    @abc.abstractmethod
    async def merge_pr(self, repo: ForgeRepo, pr: PullRequestInfo, method: str | None) -> None:
        """Merges the PR; `method` is merge/squash/rebase, None = the host's default method.

        The host gets the PR head SHA, so the merge fails if the branch changed in the meantime.
        """

    @abc.abstractmethod
    async def test_connection(self) -> ConnectionReport: ...

    async def noreply_email(self) -> str | None:
        """`noreply` address of the signed-in user for commits (cached), or None."""
        if not hasattr(self, "_noreply"):
            try:
                self._noreply: str | None = await self._fetch_noreply()
            except HttpError:
                self._noreply = None
        return self._noreply

    async def _fetch_noreply(self) -> str | None:
        return None

    async def snapshot(self, owner_path: str, *, deep: bool = False) -> ForgeSnapshot:
        """Loads everything the host checks need. Errors of individual parts are only recorded.

        `deep` also loads the repo security settings (more API requests) – only when the checks
        that need them are enabled, and not for archived repos."""
        snap = ForgeSnapshot(forge=self.name, kind=self.kind, owner_path=owner_path)
        if not valid_owner_path(owner_path):
            snap.missing_reason = "invalid repo path in the remote URL"
            return snap
        try:
            snap.repo = await self.get_repo(owner_path)
        except NotFoundError:
            snap.missing_reason = (
                "the hosting does not know the repo (deleted, renamed or no access)"
            )
            return snap
        except ForbiddenError as err:
            snap.missing_reason = "the token has no access to the repo"
            if err.detail:  # e.g. the organization rejects a long-lived fine-grained token
                snap.missing_reason += f" (hosting: {err.detail})"
            return snap
        repo = snap.repo
        branch = repo.default_branch
        if branch:
            try:
                snap.default_branch_sha, snap.protected = await self.branch_head(repo, branch)
            except HttpError as err:
                snap.errors.append(f"branch: {err}")
            try:
                snap.ci = await self.latest_ci_status(repo, branch, snap.default_branch_sha)
            except HttpError as err:
                snap.errors.append(f"CI: {err}")
        try:
            snap.alerts = await self.security_alerts(repo, snap.alerts_off)
        except HttpError as err:
            snap.errors.append(f"alerty: {err}")
        try:
            snap.open_items = await self.open_prs(repo)
        except HttpError as err:
            snap.errors.append(f"PR: {err}")
        if deep and not repo.archived:
            try:
                snap.security = await self.security_settings(repo, branch)
            except HttpError as err:
                snap.errors.append(f"security: {err}")
            else:
                _features_from_alerts(snap)
        return snap


def _features_from_alerts(snap: ForgeSnapshot) -> None:
    """Fills in unknown security features from the alert API responses (#285).

    Only admins see `security_and_analysis` and `vulnerability-alerts`; the alert list
    answers without them too – it either returns alerts (the feature is on) or says it is off."""
    sec = snap.security
    if sec is None:
        return
    known = {
        "dependabot": True if snap.alerts and "dependabot" in snap.alerts else None,
        "secret_scanning": True if snap.alerts and "secret_scanning" in snap.alerts else None,
    }
    for kind in snap.alerts_off & known.keys():
        known[kind] = False
    if all(v is None for v in known.values()):
        return
    features = sec.features or SecurityFeatures()
    if features.dependabot_alerts is None:
        features.dependabot_alerts = known["dependabot"]
    if features.secret_scanning is None:
        features.secret_scanning = known["secret_scanning"]
    sec.features = features


MERGE_PREFERENCE = ("merge", "squash", "rebase")


def pick_merge_method(repo: ForgeRepo, wanted: str) -> str | None:
    """Merge method according to the settings (`auto` = the first allowed in the order merge → squash → rebase).

    None means "do not send a method" (the host uses its own default). An explicitly chosen
    method that is disabled in the repo is returned unchanged – the host rejects it with a clear error.
    """
    if wanted != "auto":
        return wanted
    for method in MERGE_PREFERENCE:
        if method in repo.merge_methods:
            return method
    return None


def is_stale(item: PullRequest, days: int, now: datetime) -> bool:
    return item.updated_at is not None and now - item.updated_at > timedelta(days=days)
