"""GitHub (REST v3), including GitHub Enterprise via a custom URL."""

from __future__ import annotations

import re
from datetime import datetime
from typing import Any
from urllib.parse import quote, urlsplit

from repo_doctor.config import ForgeConfig
from repo_doctor.forges.base import (
    PART_ACTIONS,
    PART_COLLABORATORS,
    PART_FEATURES,
    PART_HOOKS,
    PART_KEYS,
    PART_RULES,
    PART_TAGS,
    ActionsSettings,
    BranchRules,
    CICheck,
    CIJob,
    CIState,
    CIStatus,
    CIStep,
    Collaborator,
    ConnectionReport,
    DeployKey,
    Forge,
    ForgeRepo,
    JobState,
    PullRequest,
    PullRequestInfo,
    SecurityFeatures,
    SecuritySettings,
    Webhook,
    int_field,
    no_admin_reason,
    opt_int,
    parse_time,
    str_tuple,
    sub_dict,
    valid_owner_path,
    webhook_from_url,
)
from repo_doctor.httpclient import ForbiddenError, HttpClient, HttpError, NotFoundError

BROAD_SCOPES = {
    "repo",
    "public_repo",
    "admin:org",
    "write:org",
    "admin:repo_hook",
    "delete_repo",
    "workflow",
    "write:packages",
    "delete:packages",
    "admin:public_key",
    "admin:gpg_key",
    "user",
    "admin:enterprise",
}


def api_base(url: str | None) -> str:
    if not url or url.rstrip("/") in ("https://api.github.com", "https://github.com"):
        return "https://api.github.com"
    url = url.rstrip("/")
    return url if url.endswith("/api/v3") else url + "/api/v3"


def auth_headers(token: str | None) -> dict[str, str]:
    headers = {"Accept": "application/vnd.github+json", "X-GitHub-Api-Version": "2022-11-28"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    return headers


def _merge_methods(d: dict[str, object]) -> tuple[str, ...]:
    flags = (
        ("merge", "allow_merge_commit"),
        ("squash", "allow_squash_merge"),
        ("rebase", "allow_rebase_merge"),
    )
    return tuple(method for method, key in flags if d.get(key))


def _run_check(run: dict[str, Any]) -> CICheck:
    """Check run (Actions) → CI row: running until it finishes; neutral and skipped count as passed."""
    state: CIState
    if run.get("status") != "completed":
        state = "pending"
    elif run.get("conclusion") in ("success", "neutral", "skipped"):
        state = "success"
    else:
        state = "failure"
    return CICheck(str(run.get("name") or "?"), state, str(run.get("html_url") or ""))


def _status_checks(statuses: dict[str, Any]) -> list[CICheck]:
    """Classic (third-party) commit statuses as CI rows."""
    mapped: dict[str, CIState] = {"success": "success", "failure": "failure", "error": "failure"}
    return [
        CICheck(
            str(s.get("context") or "?"),
            mapped.get(str(s.get("state")), "pending"),
            str(s.get("target_url") or ""),
        )
        for s in statuses.get("statuses") or []
    ]


def _job_state(status: object, conclusion: object) -> JobState:
    if status == "completed":
        if conclusion in ("success", "neutral"):
            return "success"
        if conclusion == "skipped":
            return "skipped"
        if conclusion == "cancelled":
            return "cancelled"
        return "failure"
    return "running" if status == "in_progress" else "queued"


def _when(value: object) -> datetime | None:
    return parse_time(value)


def _job(job: dict[str, Any], run: dict[str, Any]) -> CIJob:
    steps = [
        CIStep(
            str(st.get("name") or "?"),
            _job_state(st.get("status"), st.get("conclusion")),
            _when(st.get("started_at")),
            _when(st.get("completed_at")),
        )
        for st in sorted(job.get("steps") or [], key=lambda x: x.get("number") or 0)
    ]
    return CIJob(
        name=str(job.get("name") or "?"),
        state=_job_state(job.get("status"), job.get("conclusion")),
        url=str(job.get("html_url") or ""),
        workflow=str(run.get("name") or run.get("display_title") or ""),
        workflow_path=str(run.get("path") or "").split("@", 1)[0],
        steps=steps,
        started=_when(job.get("started_at")),
        completed=_when(job.get("completed_at")),
    )


def _pr(d: dict[str, object]) -> PullRequestInfo:
    head, base = sub_dict(d, "head"), sub_dict(d, "base")
    mergeable = d.get("mergeable")
    return PullRequestInfo(
        number=int_field(d, "number"),
        url=str(d.get("html_url") or ""),
        state="merged" if d.get("merged") or d.get("merged_at") else (
            "open" if d.get("state") == "open" else "closed"
        ),
        title=str(d.get("title") or ""),
        head_branch=str(head.get("ref") or ""),
        base_branch=str(base.get("ref") or ""),
        head_sha=str(head.get("sha") or ""),
        mergeable=mergeable if isinstance(mergeable, bool) else None,
    )  # fmt: skip


def _feature(saa: dict[str, Any], key: str) -> bool | None:
    status = sub_dict(saa, key).get("status")
    return status == "enabled" if status in ("enabled", "disabled") else None


def _features(d: dict[str, object]) -> SecurityFeatures | None:
    """`security_and_analysis` – GitHub returns it only to repo admins."""
    saa = sub_dict(d, "security_and_analysis")
    if not saa:
        return None
    return SecurityFeatures(
        secret_scanning=_feature(saa, "secret_scanning"),
        push_protection=_feature(saa, "secret_scanning_push_protection"),
    )


def _admin(d: dict[str, object]) -> bool | None:
    perms = sub_dict(d, "permissions")
    return bool(perms.get("admin")) if "admin" in perms else None


def _classic_rules(prot: dict[str, Any]) -> BranchRules:
    """Classic branch protection (`/branches/{b}/protection`)."""
    reviews = prot.get("required_pull_request_reviews")
    return BranchRules(
        required_reviews=int_field(reviews, "required_approving_review_count")
        if isinstance(reviews, dict)
        else 0,
        required_checks=isinstance(prot.get("required_status_checks"), dict),
        force_push_blocked=not sub_dict(prot, "allow_force_pushes").get("enabled", False),
        deletion_blocked=not sub_dict(prot, "allow_deletions").get("enabled", False),
        admins_enforced=bool(sub_dict(prot, "enforce_admins").get("enabled")),
        signatures_required=bool(sub_dict(prot, "required_signatures").get("enabled")),
    )


def _apply_rulesets(rules: BranchRules, items: list[Any]) -> None:
    """Rules from rulesets (`/rules/branches/{b}`) – they can only tighten the protection."""
    for item in items:
        if not isinstance(item, dict):
            continue
        kind = item.get("type")
        if kind == "pull_request":
            count = int_field(item.get("parameters"), "required_approving_review_count")
            rules.required_reviews = max(rules.required_reviews or 0, count)
        elif kind == "required_status_checks":
            rules.required_checks = True
        elif kind == "non_fast_forward":
            rules.force_push_blocked = True
        elif kind == "deletion":
            rules.deletion_blocked = True
        elif kind == "required_signatures":
            rules.signatures_required = True


WRITE_ROLES = ("admin", "maintain", "write")
# alert API response when the feature is disabled in the repo (not missing token permissions)
_DISABLED = re.compile(r"\b(?:disabled|not enabled)\b", re.IGNORECASE)


def _collaborator(d: dict[str, Any]) -> Collaborator | None:
    role = str(d.get("role_name") or "")
    if role not in WRITE_ROLES:
        perms = sub_dict(d, "permissions")
        role = next((r for r, k in zip(WRITE_ROLES, ("admin", "maintain", "push"), strict=True)
                     if perms.get(k)), "")  # fmt: skip
    return Collaborator(str(d.get("login") or "?"), role) if role else None


def _webhook(d: object) -> Webhook | None:
    config = sub_dict(d, "config")
    if not isinstance(d, dict):
        return None
    return webhook_from_url(
        config.get("url"),
        ssl_verify=str(config.get("insecure_ssl", "0")) != "1",
        has_secret="secret" in config,  # GitHub returns only "********" if one is set
        active=bool(d.get("active", True)),
    )


def _repo(d: dict[str, object]) -> ForgeRepo:
    return ForgeRepo(
        full_name=str(d.get("full_name", "")),
        default_branch=str(d["default_branch"]) if d.get("default_branch") else None,
        private=bool(d.get("private")),
        archived=bool(d.get("archived")),
        html_url=str(d.get("html_url") or ""),
        clone_ssh=str(d.get("ssh_url") or ""),
        clone_https=str(d.get("clone_url") or ""),
        pushed_at=parse_time(d.get("pushed_at")),
        fork=bool(d.get("fork")),
        description=str(d.get("description") or ""),
        size_kb=opt_int(d.get("size")),
        id=str(d.get("id") or ""),
        stars=opt_int(d.get("stargazers_count")),
        forks=opt_int(d.get("forks_count")),
        open_issues=opt_int(d.get("open_issues_count")),
        topics=str_tuple(d.get("topics")),
        created_at=parse_time(d.get("created_at")),
        merge_methods=_merge_methods(d),
        admin=_admin(d),
        features=_features(d),
    )


class GitHubForge(Forge):
    kind = "github"

    def __init__(
        self, config: ForgeConfig, client: HttpClient, *, authenticated: bool = True
    ) -> None:
        super().__init__(config, client)
        self.authenticated = authenticated

    async def list_repos(self) -> list[ForgeRepo]:
        params: dict[str, str | int]
        if self.config.org:
            url, params = f"/orgs/{quote(self.config.org)}/repos", {"per_page": 100, "type": "all"}
        elif self.authenticated:
            url, params = (
                "/user/repos",
                {"per_page": 100, "affiliation": "owner,collaborator,organization_member"},
            )
        elif self.config.user:
            url, params = f"/users/{quote(self.config.user)}/repos", {"per_page": 100}
        else:
            return []
        return [_repo(d) for d in await self.client.paginate(url, params=params)]

    async def get_repo(self, owner_path: str) -> ForgeRepo:
        return _repo(await self.client.get_json(f"/repos/{owner_path}"))

    async def branch_head(self, repo: ForgeRepo, branch: str) -> tuple[str | None, bool | None]:
        data = await self.client.get_json(
            f"/repos/{repo.full_name}/branches/{quote(branch, safe='')}"
        )
        sha = (data.get("commit") or {}).get("sha")
        protected = data.get("protected")
        return sha, bool(protected) if protected is not None else None

    async def latest_ci_status(self, repo: ForgeRepo, branch: str, sha: str | None) -> CIStatus:
        try:
            data = await self.client.get_json(
                f"/repos/{repo.full_name}/actions/runs", params={"branch": branch, "per_page": 20}
            )
        except (NotFoundError, ForbiddenError):
            return CIStatus("unknown", branch)
        # Runs started by GitHub itself (dependency graph, Dependabot…: event `dynamic`) are not
        # the project's CI – their failure is a problem on the host side, not in the repo (#285).
        runs = [r for r in data.get("workflow_runs") or [] if r.get("event") != "dynamic"]
        if not runs:
            return CIStatus("none", branch)
        run = runs[0]
        conclusion = run.get("conclusion")
        if run.get("status") != "completed":
            state: CIState = "pending"
        elif conclusion in ("failure", "timed_out", "startup_failure"):
            state = "failure"
        elif conclusion == "success":
            state = "success"
        else:
            state = "none"
        return CIStatus(
            state, branch, str(run.get("run_number") or ""), str(run.get("html_url") or "")
        )

    async def find_pr(self, repo: ForgeRepo, head: str) -> PullRequestInfo | None:
        owner = repo.full_name.split("/", 1)[0]
        items = await self.client.get_json(
            f"/repos/{repo.full_name}/pulls",
            params={
                "head": f"{owner}:{head}",
                "state": "all",
                "sort": "created",
                "direction": "desc",
                "per_page": 1,
            },
            ttl=0,
        )
        return _pr(items[0]) if isinstance(items, list) and items else None

    async def get_pr(self, repo: ForgeRepo, number: int) -> PullRequestInfo:
        return _pr(await self.client.get_json(f"/repos/{repo.full_name}/pulls/{number}", ttl=0))

    async def create_pr(
        self, repo: ForgeRepo, *, head: str, base: str, title: str, body: str
    ) -> PullRequestInfo:
        data = await self.client.post_json(
            f"/repos/{repo.full_name}/pulls",
            {"title": title, "head": head, "base": base, "body": body},
            ttl=0,
        )
        return _pr(data)

    async def _optional(self, path: str, params: dict[str, Any] | None = None) -> Any:
        """A GET that returns None instead of an error (403) for a token without permission."""
        try:
            return await self.client.get_json(path, params=params, ttl=0)
        except ForbiddenError:
            return None

    async def pr_ci(self, repo: ForgeRepo, pr: PullRequestInfo) -> CIStatus:
        """Check runs (Actions) and classic commit statuses of the PR's last commit.

        A fine-grained token cannot read check-runs at all (only a GitHub App can) – then the
        state is taken from Actions runs (`actions/runs?head_sha=`), which a token with the
        *Actions* permission can read (#200). The state is "unknown" only when none of that
        can be read."""
        sha = pr.head_sha
        if not sha:
            return CIStatus("unknown", pr.head_branch)
        base = f"/repos/{repo.full_name}/commits/{sha}"
        try:
            runs = await self._optional(f"{base}/check-runs", {"per_page": 100})
            statuses = await self._optional(f"{base}/status")
            actions = None
            if runs is None:
                actions = await self._optional(
                    f"/repos/{repo.full_name}/actions/runs", {"head_sha": sha, "per_page": 30}
                )
        except NotFoundError:
            return CIStatus("unknown", pr.head_branch)
        note = ""
        if runs is not None:
            items = runs.get("check_runs") or []
        elif actions is not None:
            items = actions.get("workflow_runs") or []
            note = "status from Actions runs – the token may not read check-runs (a fine-grained token never can)"
        else:
            items = []
        if runs is None and actions is None and statuses is None:
            return CIStatus(
                "unknown",
                pr.head_branch,
                "",
                pr.url,
                note="the token may not read check-runs, Actions runs or commit statuses – give it the Actions and Commit statuses permissions (read)",
            )
        statuses = statuses or {}
        failed = {"failure", "timed_out", "cancelled", "action_required", "startup_failure"}
        done = {"success", "neutral", "skipped"}
        states = [str(r.get("conclusion")) if r.get("status") == "completed" else "pending"
                  for r in items]  # fmt: skip
        legacy = str(statuses.get("state") or "") if statuses.get("total_count") else ""
        if any(x in failed for x in states) or legacy in ("failure", "error"):
            state: CIState = "failure"
        elif any(x == "pending" for x in states) or legacy == "pending":
            state = "pending"
        elif (states and all(x in done for x in states)) or legacy == "success":
            state = "success"
        elif not states and not legacy:
            # without check-runs and without Actions we do not know whether CI runs at all – not "no CI"
            state = "none" if runs is not None or actions is not None else "unknown"
        else:
            state = "unknown"
        return CIStatus(
            state,
            pr.head_branch,
            "",
            pr.url,
            [*map(_run_check, items), *_status_checks(statuses)],
            await self._jobs(repo, sha) if actions is None or items else [],
            note,
        )

    async def _jobs(self, repo: ForgeRepo, sha: str) -> list[CIJob]:
        """Jobs of all workflow runs of the commit (with steps); empty without the Actions permission."""
        jobs: list[CIJob] = []
        try:
            runs = await self.client.get_json(
                f"/repos/{repo.full_name}/actions/runs",
                params={"head_sha": sha, "per_page": 30},
                ttl=0,
            )
            for run in sorted(runs.get("workflow_runs") or [], key=lambda r: r.get("id") or 0):
                data = await self.client.get_json(
                    f"/repos/{repo.full_name}/actions/runs/{run.get('id')}/jobs",
                    params={"per_page": 100, "filter": "latest"},
                    ttl=0,
                )
                jobs += [_job(j, run) for j in data.get("jobs") or []]
        except HttpError:  # the graph is only an extra, it must not break the CI summary
            return jobs
        return jobs

    async def merge_pr(self, repo: ForgeRepo, pr: PullRequestInfo, method: str | None) -> None:
        payload: dict[str, str] = {"sha": pr.head_sha}
        if method:
            payload["merge_method"] = method
        await self.client.request_json(
            "PUT", f"/repos/{repo.full_name}/pulls/{pr.number}/merge", json_body=payload, ttl=0
        )

    async def security_alerts(
        self, repo: ForgeRepo, off: set[str] | None = None
    ) -> dict[str, int] | None:
        result: dict[str, int] = {}
        for kind, path in (
            ("dependabot", "dependabot/alerts"),
            ("secret_scanning", "secret-scanning/alerts"),
            ("code_scanning", "code-scanning/alerts"),
        ):
            try:
                items = await self.client.paginate(
                    f"/repos/{repo.full_name}/{path}",
                    params={"state": "open", "per_page": 100},
                    max_pages=5,
                )
            except (NotFoundError, ForbiddenError) as err:
                # "Dependabot alerts are disabled for this repository." (403),
                # "Secret scanning is disabled on this repository." (404)
                if off is not None and _DISABLED.search(err.detail):
                    off.add(kind)
                continue
            result[kind] = len(items)
        return result or None

    async def security_settings(self, repo: ForgeRepo, branch: str | None) -> SecuritySettings:
        """Branch protection (classic and rulesets), features, Actions, keys, webhooks, collaborators.

        Most settings are for repo admins only – without the rights the request is not sent at
        all and the part is recorded in `skipped`. Rules from rulesets and tags are visible to
        anyone who can read the repo."""
        sec = SecuritySettings()
        base = f"/repos/{repo.full_name}"
        admin = repo.admin is True
        if not admin:
            for part in (PART_FEATURES, PART_ACTIONS, PART_KEYS, PART_HOOKS, PART_COLLABORATORS):
                sec.skipped[part] = no_admin_reason()
        if branch:
            await self._branch_rules(sec, base, quote(branch, safe=""), admin)
        try:
            rulesets = await self.client.get_json(
                f"{base}/rulesets", params={"includes_parents": "true", "per_page": 100}
            )
            sec.tags_protected = any(
                isinstance(r, dict)
                and r.get("target") == "tag"
                and r.get("enforcement") == "active"
                for r in rulesets or []
            )
        except (NotFoundError, ForbiddenError):
            sec.skipped[PART_TAGS] = no_admin_reason()
        if not admin:
            return sec
        features = repo.features or SecurityFeatures()
        try:
            await self.client.get_json(f"{base}/vulnerability-alerts")  # 204 = enabled
            features.dependabot_alerts = True
        except NotFoundError:
            features.dependabot_alerts = False
        except ForbiddenError:
            pass
        sec.features = features
        await self._actions(sec, base, public=not repo.private)
        try:
            keys = await self.client.paginate(f"{base}/keys", params={"per_page": 100}, max_pages=3)
            sec.deploy_keys = [
                DeployKey(str(k.get("title") or "?"), bool(k.get("read_only")))
                for k in keys
                if isinstance(k, dict)
            ]
        except (NotFoundError, ForbiddenError):
            sec.skipped[PART_KEYS] = no_admin_reason()
        try:
            hooks = await self.client.paginate(
                f"{base}/hooks", params={"per_page": 100}, max_pages=3
            )
            sec.webhooks = [h for h in map(_webhook, hooks) if h is not None]
        except (NotFoundError, ForbiddenError):
            sec.skipped[PART_HOOKS] = no_admin_reason()
        try:
            people = await self.client.paginate(
                f"{base}/collaborators",
                params={"affiliation": "outside", "per_page": 100},
                max_pages=3,
            )
            sec.collaborators = [
                c for c in (_collaborator(p) for p in people if isinstance(p, dict)) if c
            ]
        except (NotFoundError, ForbiddenError):
            sec.skipped[PART_COLLABORATORS] = no_admin_reason()
        return sec

    async def _branch_rules(
        self, sec: SecuritySettings, base: str, branch: str, admin: bool
    ) -> None:
        rules: BranchRules | None = None
        found = False  # the branch has classic protection or a ruleset targets it
        if admin:
            try:
                prot = await self.client.get_json(f"{base}/branches/{branch}/protection")
                rules, found = _classic_rules(prot), True
            except NotFoundError:  # no classic protection – rulesets fill in what applies
                rules = BranchRules(0, False, False, False, None, False)
            except ForbiddenError:
                sec.skipped[PART_RULES] = no_admin_reason()
        else:
            sec.skipped[PART_RULES] = no_admin_reason()
        try:
            items = await self.client.get_json(f"{base}/rules/branches/{branch}")
        except (NotFoundError, ForbiddenError):
            items = []
        if isinstance(items, list) and items:
            rules, found = rules or BranchRules(), True
            _apply_rulesets(rules, items)
        if found and rules is not None:
            sec.rules = rules
            sec.skipped.pop(PART_RULES, None)

    async def _actions(self, sec: SecuritySettings, base: str, *, public: bool) -> None:
        try:
            perms = await self.client.get_json(f"{base}/actions/permissions/workflow")
        except (NotFoundError, ForbiddenError):
            sec.skipped[PART_ACTIONS] = no_admin_reason()
            return
        actions = ActionsSettings(
            default_write=perms.get("default_workflow_permissions") == "write",
            can_approve_prs=bool(perms.get("can_approve_pull_request_reviews")),
        )
        if public:
            try:
                fork = await self.client.get_json(
                    f"{base}/actions/permissions/fork-pr-contributor-approval"
                )
                actions.fork_approval = str(fork.get("approval_policy") or "") or None
            except (NotFoundError, ForbiddenError):
                pass
        sec.actions = actions

    async def open_prs(self, repo: ForgeRepo) -> list[PullRequest]:
        items = await self.client.paginate(
            f"/repos/{repo.full_name}/issues",
            params={"state": "open", "per_page": 100},
            max_pages=3,
        )
        return [
            PullRequest(
                number=int(i.get("number", 0)),
                title=str(i.get("title", "")),
                updated_at=parse_time(i.get("updated_at")),
                kind="pr" if "pull_request" in i else "issue",
            )
            for i in items
        ]

    async def resolve_ref(self, owner_repo: str, ref: str) -> str | None:
        """SHA of the commit an action's tag/branch points to (for pinning in ci-security)."""
        if not valid_owner_path(owner_repo) or not ref or ref.startswith("-"):
            return None
        try:
            data = await self.client.get_json(f"/repos/{owner_repo}/commits/{quote(ref, safe='')}")
        except HttpError:
            return None
        sha = str(data.get("sha", "")) if isinstance(data, dict) else ""
        return sha if re.fullmatch(r"[0-9a-f]{40}", sha) else None

    async def _fetch_noreply(self) -> str | None:
        if not self.authenticated:
            return None
        user = await self.client.get_json("/user")
        uid, login = user.get("id"), user.get("login")
        if not uid or not login:
            return None
        host = urlsplit(api_base(self.config.url)).hostname or "api.github.com"
        domain = "users.noreply.github.com" if host == "api.github.com" else f"users.noreply.{host}"
        return f"{uid}+{login}@{domain}"

    async def test_connection(self) -> ConnectionReport:
        warnings: list[str] = []
        try:
            if self.authenticated:
                user = await self.client.get_json("/user")
                login = str(user.get("login", ""))
                scopes_header = self.client.last_headers.get("x-oauth-scopes")
            else:
                if not self.config.user and not self.config.org:
                    return ConnectionReport(
                        False, error="without a token, fill in a user or organization"
                    )
                target = (
                    f"/orgs/{quote(self.config.org)}"
                    if self.config.org
                    else f"/users/{quote(self.config.user or '')}"
                )
                user = await self.client.get_json(target)
                login = str(user.get("login", ""))
                scopes_header = None
                warnings.append("no token: public data only and a limit of 60 requests per hour")
            repos = await self.list_repos()
        except HttpError as err:
            return ConnectionReport(False, error=str(err))
        if self.authenticated and (warn := await self._ci_probe(repos)):
            warnings.append(warn)
        scopes = [s.strip() for s in (scopes_header or "").split(",") if s.strip()]
        broad = sorted(set(scopes) & BROAD_SCOPES)
        if broad:
            warnings.append(
                "the token has unnecessarily broad permissions ({scopes}); a fine-grained token with Metadata, Contents, Actions and Dependabot alerts: read-only is enough for a scan (PRs and merges from sending fixes additionally need Contents and Pull requests: read & write)".format(
                    scopes=", ".join(broad)
                )
            )
        return ConnectionReport(
            True, user=login, repo_count=len(repos), scopes=scopes, warnings=warnings
        )

    async def _ci_probe(self, repos: list[ForgeRepo]) -> str | None:
        """Can the token read the CI state? Tries Actions runs on the first private repo (a public
        one passes even without permission, which would tell nothing). A fine-grained token never
        reads check-runs – the CI state then comes from Actions (#200), so a warning makes sense
        only without Actions."""
        target = next((r for r in repos if r.private and not r.archived), None)
        if target is None:
            return None
        try:
            await self.client.get_json(
                f"/repos/{target.full_name}/actions/runs", params={"per_page": 1}, ttl=0
            )
        except ForbiddenError:
            return f"the token may not read Actions runs (e.g. for {target.full_name}) – the CI status of PRs cannot be determined and Publishing fixes will not offer a merge; give the token the Actions and Commit statuses permissions: read-only"
        except HttpError:
            return None
        return None

    async def public_visibility(self, owner_path: str) -> str:
        """Unauthenticated request: 200 → public; 404 → private or does not exist (unknown)."""
        try:
            data = await self.client.get_json(f"/repos/{owner_path}")
        except HttpError:
            return "unknown"
        return "private" if data.get("private") else "public"
