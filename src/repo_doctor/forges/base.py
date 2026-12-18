"""Společné rozhraní git hostingů.

Čtecí operace slouží skenu. Zápisové (`create_pr`, `merge_pr`) volá jen odeslání oprav
(`repo_doctor.publish`), vždy až po náhledu a potvrzení; neposílají se přes cache.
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
from repo_doctor.i18n import _

CIState = Literal["success", "failure", "pending", "none", "unknown"]


@dataclass
class SecurityFeatures:
    """Bezpečnostní funkce hostingu (GitHub); None = neznámo (token nemá práva správce)."""

    secret_scanning: bool | None = None
    push_protection: bool | None = None
    dependabot_alerts: bool | None = None


@dataclass
class BranchRules:
    """Podrobná ochrana výchozí větve (klasická ochrana i rulesets dohromady); None = neznámo."""

    required_reviews: int | None = None  # počet povinných schválení (0 = PR bez schválení)
    required_checks: bool | None = None
    force_push_blocked: bool | None = None
    deletion_blocked: bool | None = None
    admins_enforced: bool | None = None  # False = správci pravidla obejdou
    signatures_required: bool | None = None


@dataclass
class ActionsSettings:
    """Nastavení CI hostingu (GitHub Actions)."""

    default_write: bool | None = None  # výchozí práva GITHUB_TOKEN na zápis
    can_approve_prs: bool | None = None  # workflow smí schvalovat PR
    fork_approval: str | None = None  # politika schvalování běhů z forků (veřejná repa)


@dataclass
class DeployKey:
    title: str
    read_only: bool


@dataclass
class Webhook:
    """Webhook repa – jen schéma a host (cesta a query můžou obsahovat tajemství)."""

    scheme: str
    host: str
    ssl_verify: bool | None = None
    has_secret: bool | None = None  # None = hosting to neprozradí
    active: bool = True


@dataclass
class Collaborator:
    login: str
    permission: str  # admin / maintain / write


@dataclass
class SecuritySettings:
    """Bezpečnostní nastavení repa na hostingu. `skipped`: část → důvod, proč chybí."""

    rules: BranchRules | None = None
    tags_protected: bool | None = None
    features: SecurityFeatures | None = None
    actions: ActionsSettings | None = None
    deploy_keys: list[DeployKey] | None = None
    webhooks: list[Webhook] | None = None
    collaborators: list[Collaborator] | None = None  # externí spolupracovníci s právem zápisu
    skipped: dict[str, str] = field(default_factory=dict)


# části SecuritySettings (klíče `skipped`)
PART_RULES = "rules"
PART_TAGS = "tags"
PART_FEATURES = "features"
PART_ACTIONS = "actions"
PART_KEYS = "deploy_keys"
PART_HOOKS = "webhooks"
PART_COLLABORATORS = "collaborators"


def no_admin_reason() -> str:
    return _("token nemá práva správce repa (nastavení vidí jen správce)")


def unsupported_reason(kind: str) -> str:
    return _("API hostingu {kind} tohle nastavení neposkytuje").format(kind=kind)


def webhook_from_url(url: object, **kw: Any) -> Webhook | None:
    """Webhook z URL – uloží se jen schéma a host, nic z cesty ani query."""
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
    id: str = ""  # interní ID (GitLab)
    stars: int | None = None
    forks: int | None = None
    open_issues: int | None = None  # u GitHubu včetně PR – scanner je odečte
    topics: tuple[str, ...] = ()
    created_at: datetime | None = None
    merge_methods: tuple[str, ...] = ()  # povolené metody merge (merge, squash, rebase)
    size_kb: int | None = None  # velikost repa podle hostingu (KB), None = neznámá
    # přihlášený uživatel je správce repa (GitHub/Gitea admin, GitLab maintainer+); None = neznámo
    admin: bool | None = None
    # GitHub `security_and_analysis` (jen pro správce), GitLab „merge jen po zelené pipeline“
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
    """Jedna kontrola CI (job, check run nebo commit status) – jen pro zobrazení."""

    name: str
    state: CIState
    url: str = ""


JobState = Literal["success", "failure", "running", "queued", "skipped", "cancelled"]


@dataclass
class CIStep:
    """Krok jobu CI (jen GitHub Actions) – pro rozbalený job v pohledu Průběh."""

    name: str
    state: JobState
    started: datetime | None = None
    completed: datetime | None = None


@dataclass
class CIJob:
    """Job CI pro graf průběhu: stav, čas, kroky a závislosti (`needs`, podle názvů jobů)."""

    name: str
    state: JobState
    url: str = ""
    workflow: str = ""  # skupina jobů: workflow (GitHub, Gitea), pipeline (GitLab)
    workflow_path: str = ""  # GitHub: soubor workflow v repu, ze kterého se čtou `needs`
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
    checks: list[CICheck] = field(default_factory=list)  # vyplňuje jen `pr_ci`
    jobs: list[CIJob] = field(default_factory=list)  # vyplňuje jen `pr_ci` (graf průběhu)
    note: str = ""  # odkud stav je / proč chybí (např. check-runs bez práva → běhy Actions)


@dataclass
class PullRequest:
    number: int
    title: str
    updated_at: datetime | None
    kind: Literal["pr", "issue"] = "pr"


PRState = Literal["open", "merged", "closed"]


@dataclass
class PullRequestInfo:
    """Pull/merge request vytvořený z opravné větve (stav se čte vždy čerstvě)."""

    number: int
    url: str
    state: PRState
    title: str = ""
    head_branch: str = ""
    base_branch: str = ""
    head_sha: str = ""
    mergeable: bool | None = None  # None = hosting to ještě počítá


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
    """Data z hostingu o jednom repozitáři (předem načtená, kontroly už síť nevolají)."""

    forge: str
    kind: str
    owner_path: str
    repo: ForgeRepo | None = None
    missing_reason: str | None = None
    default_branch_sha: str | None = None
    ci: CIStatus | None = None
    protected: bool | None = None
    alerts: dict[str, int] | None = None
    # druhy alertů, které API hlásí jako vypnuté v repu („Dependabot alerts are disabled…“)
    alerts_off: set[str] = field(default_factory=set)
    open_items: list[PullRequest] = field(default_factory=list)
    security: SecuritySettings | None = None  # jen s `deep=True` (zapnuté kontroly nastavení)
    errors: list[str] = field(default_factory=list)


_OWNER_PATH = re.compile(r"[A-Za-z0-9_.-]+(/[A-Za-z0-9_.-]+)+")


def valid_owner_path(owner_path: str) -> bool:
    """`owner/repo` (GitLab i s podskupinami). Brání posílání dotazů na libovolné cesty API."""
    return bool(_OWNER_PATH.fullmatch(owner_path)) and not any(
        part in {".", ".."} for part in owner_path.split("/")
    )


def opt_int(value: object) -> int | None:
    return value if isinstance(value, int) and not isinstance(value, bool) else None


def sub_dict(value: object, key: str) -> dict[str, Any]:
    """Vnořený objekt z JSON odpovědi (`{}`, pokud chybí nebo není objekt)."""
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
    """Základ implementace hostingu. `client` má nastavenou base URL API a autorizaci."""

    kind: str = ""
    authenticated: bool = True  # False = bez tokenu (zápis nejde)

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
        """(SHA posledního commitu, je chráněná?)"""

    @abc.abstractmethod
    async def latest_ci_status(self, repo: ForgeRepo, branch: str, sha: str | None) -> CIStatus: ...

    async def branch_protection(self, repo: ForgeRepo, branch: str) -> bool | None:
        return (await self.branch_head(repo, branch))[1]

    async def security_alerts(
        self, repo: ForgeRepo, off: set[str] | None = None
    ) -> dict[str, int] | None:
        """Počty otevřených alertů podle druhu; druhy, které jsou v repu vypnuté, přidá do `off`."""
        return None  # hosting je neumí zjistit

    async def security_settings(self, repo: ForgeRepo, branch: str | None) -> SecuritySettings:
        """Bezpečnostní nastavení repa (ochrana větve, klíče, webhooky…). Chybějící práva tokenu
        se zapíšou do `skipped`, nejsou chyba."""
        reason = unsupported_reason(self.kind)
        parts = (PART_RULES, PART_TAGS, PART_FEATURES, PART_ACTIONS, PART_KEYS, PART_HOOKS)
        return SecuritySettings(skipped=dict.fromkeys((*parts, PART_COLLABORATORS), reason))

    @abc.abstractmethod
    async def open_prs(self, repo: ForgeRepo) -> list[PullRequest]: ...

    @abc.abstractmethod
    async def find_pr(self, repo: ForgeRepo, head: str) -> PullRequestInfo | None:
        """Nejnovější PR/MR z větve `head` (otevřený, mergnutý i zavřený), jinak None."""

    @abc.abstractmethod
    async def get_pr(self, repo: ForgeRepo, number: int) -> PullRequestInfo: ...

    @abc.abstractmethod
    async def create_pr(
        self, repo: ForgeRepo, *, head: str, base: str, title: str, body: str
    ) -> PullRequestInfo: ...

    @abc.abstractmethod
    async def pr_ci(self, repo: ForgeRepo, pr: PullRequestInfo) -> CIStatus:
        """Stav CI pro poslední commit PR (ne pro výchozí větev)."""

    @abc.abstractmethod
    async def merge_pr(self, repo: ForgeRepo, pr: PullRequestInfo, method: str | None) -> None:
        """Mergne PR; `method` je merge/squash/rebase, None = výchozí metoda hostingu.

        Hosting dostane SHA hlavičky PR, takže merge selže, pokud se větev mezitím změnila.
        """

    @abc.abstractmethod
    async def test_connection(self) -> ConnectionReport: ...

    async def noreply_email(self) -> str | None:
        """`noreply` adresa přihlášeného uživatele pro commity (cachovaná), nebo None."""
        if not hasattr(self, "_noreply"):
            try:
                self._noreply: str | None = await self._fetch_noreply()
            except HttpError:
                self._noreply = None
        return self._noreply

    async def _fetch_noreply(self) -> str | None:
        return None

    async def snapshot(self, owner_path: str, *, deep: bool = False) -> ForgeSnapshot:
        """Načte vše potřebné pro kontroly hostingu. Chyby jednotlivých částí jen zaznamená.

        `deep` načte i bezpečnostní nastavení repa (víc dotazů na API) – jen když jsou zapnuté
        kontroly, které je potřebují, a ne u archivovaných rep."""
        snap = ForgeSnapshot(forge=self.name, kind=self.kind, owner_path=owner_path)
        if not valid_owner_path(owner_path):
            snap.missing_reason = _("neplatná cesta repa v URL remote")
            return snap
        try:
            snap.repo = await self.get_repo(owner_path)
        except NotFoundError:
            snap.missing_reason = _("hosting repo nezná (smazané, přejmenované nebo bez přístupu)")
            return snap
        except ForbiddenError as err:
            snap.missing_reason = _("k repu nemá token přístup")
            if err.detail:  # např. organizace odmítá fine-grained token s dlouhou platností
                snap.missing_reason += _(" (hosting: {detail})").format(detail=err.detail)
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
    """Doplní neznámé bezpečnostní funkce z odpovědí API alertů (#285).

    `security_and_analysis` i `vulnerability-alerts` vidí jen správce; seznam alertů ale
    odpoví i bez nich – buď alerty vrátí (funkce je zapnutá), nebo řekne, že je vypnutá."""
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
    """Metoda merge podle nastavení (`auto` = první povolená v pořadí merge → squash → rebase).

    None znamená „neposílej metodu“ (hosting použije vlastní výchozí). Výslovně zvolenou,
    ale v repu zakázanou metodu vrací beze změny – hosting ji odmítne srozumitelnou chybou.
    """
    if wanted != "auto":
        return wanted
    for method in MERGE_PREFERENCE:
        if method in repo.merge_methods:
            return method
    return None


def is_stale(item: PullRequest, days: int, now: datetime) -> bool:
    return item.updated_at is not None and now - item.updated_at > timedelta(days=days)
