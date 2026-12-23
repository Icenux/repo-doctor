"""Optional check whether a found token is still valid (#258).

The most sensitive thing repo-doctor can do: a found token is sent to its provider, which
reports whether it is valid. Therefore:

- Never on its own. No scan, scheduled scan, `guard` or MCP server calls this module (a test
  enforces it); only an explicit action on a single finding in the TUI or the `verify-token`
  command runs it, always after a preview and confirmation (default "Cancel").
- The token goes only to the provider's official API host matching its format (fixed table
  `PROVIDERS`), never to a host from the repo, the finding or a redirect. Only `https`,
  redirects are not followed, proxies from the environment and `allow_http_hosts` are not used.
  A self-hosted instance (GitLab) only when the user has it configured as their hosting and the
  repo belongs to it.
- Only a read-only "who am I" request – nothing that changes state, lists data or revokes the
  token (for a GitHub App installation token, which may not call "who am I", only the rate
  limit status).
- The token value is read from the working tree or a commit only at the time of the action,
  is kept only in memory in `masking.Token` and is never written anywhere. Only the verdict is
  kept from the response.
- The verdict is cautious: "invalid" neither hides the finding nor lowers it (401 can also mean
  an IP restriction or a token for another instance), "valid" raises confidence to certain,
  a network error = cannot verify.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from enum import StrEnum
from pathlib import Path
from typing import Literal
from urllib.parse import urlsplit

import httpx

from repo_doctor.config import Config
from repo_doctor.forges.urls import forge_web_host
from repo_doctor.gitwrap import Git, GitError
from repo_doctor.httpclient import USER_AGENT
from repo_doctor.masking import Token, mask
from repo_doctor.models import Confidence, Finding, RepoResult
from repo_doctor.netpolicy import normalize_host
from repo_doctor.secrets_scan import RULES, fingerprint

TIMEOUT_S = 10.0  # one request, no retries
MAX_FILE_BYTES = 4 * 1024 * 1024  # a larger file is not read just for one token
SECRET_CHECKS = ("secrets-tree", "secrets-history")
DATA_KEY = "liveness"  # verdict in `Finding.data` (only "live" / "dead" / "unknown")

Auth = Literal["bearer", "private-token"]


class Verdict(StrEnum):
    LIVE = "live"
    DEAD = "dead"
    UNKNOWN = "unknown"

    @property
    def label(self) -> str:
        return {
            "live": "live",
            "dead": "not live",
            "unknown": "cannot verify",
        }[self.value]


@dataclass(frozen=True)
class Provider:
    """Token provider: format, official API host and a harmless "who am I" request."""

    id: str
    label: str
    pattern: re.Pattern[str]  # the whole token (fullmatch)
    host: str
    path: str
    auth: Auth = "bearer"
    # Hosting type that issues the same format on self-hosted instances too. `issuer`:
    # "remote" = the repo's remote decides the instance (public service `web_host`, or your
    # https hosting from the config), otherwise refused; "public" = the public service unless
    # the repo has a remote on your own instance (GitHub Enterprise); "" = public service only.
    forge_type: str | None = None
    web_host: str | None = None
    issuer: Literal["", "remote", "public"] = ""
    slack: bool = False  # Slack always answers 200, the verdict is in the body (`ok`, `error`)
    # GitHub's `/rate_limit` answers 200 even without auth: "valid" only with an authenticated limit
    rate_limit: bool = False


def _p(pattern: str) -> re.Pattern[str]:
    return re.compile(pattern)


# Fixed table (#258). Refresh tokens (ghr_, xoxr-, dor_v1_) are not used for authentication –
# the request would always end with 401 and a wrong "invalid", so they are missing.
PROVIDERS: tuple[Provider, ...] = (
    Provider(
        "github",
        "GitHub",
        _p(r"(?:gh[pou]_[A-Za-z0-9]{36,255}|github_pat_[A-Za-z0-9_]{60,255})"),
        "api.github.com",
        "/user",
        forge_type="github",
        web_host="github.com",
        issuer="public",
    ),
    # A GitHub App installation token (`ghs_`, also GITHUB_TOKEN from Actions) is not a user:
    # `/user` returns 403. It may call `/rate_limit` (on GitHub's list for installation tokens),
    # which changes nothing, returns no repository or account data, only request counts, and
    # does not count against the limit; an invalid token gets 401 like any authenticated request.
    Provider(
        "github-app",
        "GitHub",
        _p(r"ghs_[A-Za-z0-9]{36,255}"),
        "api.github.com",
        "/rate_limit",
        forge_type="github",
        web_host="github.com",
        issuer="public",
        rate_limit=True,
    ),
    Provider(
        "gitlab",
        "GitLab",
        _p(r"glpat-[A-Za-z0-9_\-]{20,}"),
        "gitlab.com",
        "/api/v4/personal_access_tokens/self",
        auth="private-token",
        forge_type="gitlab",
        web_host="gitlab.com",
        issuer="remote",
    ),
    Provider("npm", "npm", _p(r"npm_[A-Za-z0-9]{36}"), "registry.npmjs.org", "/-/whoami"),
    Provider(
        "slack",
        "Slack",
        _p(r"xox[abpos]-[A-Za-z0-9-]{10,}"),
        "slack.com",
        "/api/auth.test",
        slack=True,
    ),
    Provider(
        "huggingface",
        "Hugging Face",
        _p(r"hf_[A-Za-z0-9]{30,40}"),
        "huggingface.co",
        "/api/whoami-v2",
    ),
    Provider(
        "digitalocean",
        "DigitalOcean",
        _p(r"do[po]_v1_[a-f0-9]{64}"),
        "api.digitalocean.com",
        "/v2/account",
    ),
    Provider(
        "stripe",
        "Stripe",
        _p(r"(?:sk|rk)_live_[A-Za-z0-9]{20,99}"),
        "api.stripe.com",
        "/v1/account",
    ),
)
# GitHub's rate limit without auth (per IP address); an authenticated token has a higher one
ANONYMOUS_RATE_LIMIT = 60
# Slack: errors that mean an invalid token (others, e.g. `ratelimited`, = cannot verify)
SLACK_DEAD = frozenset(
    {"invalid_auth", "not_authed", "token_revoked", "token_expired", "account_inactive"}
)
UNSUPPORTED_NOTE = "Only GitHub, GitLab, npm, Slack, Hugging Face, DigitalOcean and Stripe tokens can be verified. Neither PyPI nor AWS offers a read-only request that would check a token."


class LivenessRefused(Exception):
    """The check is not performed; the message is for the user and never contains the token."""


@dataclass(frozen=True)
class Target:
    provider: Provider
    host: str  # hostname without port
    port: int | None
    url: str
    forge: str | None = None  # hosting name from the config if it is a self-hosted instance

    @property
    def netloc(self) -> str:
        return f"{self.host}:{self.port}" if self.port else self.host


@dataclass(frozen=True, repr=False)
class Plan:
    """A prepared check of one finding. The token is only in memory and `repr` does not reveal it."""

    finding_key: str
    kind: str
    masked: str
    target: Target
    token: Token

    def __repr__(self) -> str:
        return f"Plan({self.target.provider.id}, {self.masked})"


@dataclass(frozen=True)
class Result:
    verdict: Verdict
    reason: str
    status: int | None = None


def identify(value: str) -> Provider | None:
    return next((p for p in PROVIDERS if p.pattern.fullmatch(value)), None)


def supports(finding: Finding) -> bool:
    """A secret finding whose token can be looked up (fingerprint in the key `rule:fingerprint`)."""
    return finding.check_id in SECRET_CHECKS and ":" in (finding.key or "")


def _fp(finding: Finding) -> str:
    return (finding.key or "").split(":", 1)[1]


def _find(text: str, fp: str) -> Token | None:
    """Token with fingerprint `fp` in the text – only a value some provider can verify."""
    seen: set[str] = set()
    for line in text.splitlines():
        for rule in RULES:
            for m in rule.pattern.finditer(line):
                value = m.group(rule.group)
                if value in seen or identify(value) is None:
                    continue
                seen.add(value)
                if fingerprint(value) == fp:
                    return Token(value)
    return None


def _read_text(repo_path: Path, finding: Finding) -> str:
    where = finding.location
    source = str(finding.data.get("source", ""))
    if finding.check_id == "secrets-tree":
        rel = where.path or ""
        target = repo_path / rel
        try:
            resolved = target.resolve()
            if (
                not rel
                or target.is_symlink()
                or not resolved.is_relative_to(repo_path.resolve())
                or not target.is_file()
                or target.stat().st_size > MAX_FILE_BYTES
            ):
                raise LivenessRefused(f"File {rel} is not in the working tree or is too large.")
            return target.read_bytes().decode("utf-8", "replace")
        except OSError as err:
            raise LivenessRefused(f"File {rel} cannot be read.") from err
    git = Git(repo_path)
    try:
        if source == "message" and where.commit:
            return git.run("log", "-1", "--format=%B", where.commit, "--", check=False)
        if where.commit and where.path and source in ("", "unreachable"):
            data = git.show_file(where.commit, where.path)
            if data is not None and len(data) <= MAX_FILE_BYTES:
                return data.decode("utf-8", "replace")
            raise LivenessRefused(
                f"File {where.path} in commit {where.commit[:7]} is no longer in git."
            )
    except GitError as err:
        raise LivenessRefused("git could not read the content.") from err
    raise LivenessRefused("A token in a stash or a tag annotation is not verified.")


def _remote_hosts(repo: RepoResult) -> list[str]:
    """Hosts of the repo's remotes (detected during the scan), lowercase; unreadable ones are skipped."""
    out: list[str] = []
    for remote in repo.remotes:
        host = normalize_host(remote.host or "")
        if isinstance(host, str) and host not in out:
            out.append(host)
    return out


def _unknown_instance(provider: Provider, hosts: list[str]) -> LivenessRefused:
    return LivenessRefused(
        "Cannot tell which {provider} instance the token is from (repo remotes: {hosts}) – nothing was sent. Check it by hand on your instance.".format(
            provider=provider.label, hosts=", ".join(hosts) or "none"
        )
    )


def target_for(provider: Provider, config: Config, repo: RepoResult) -> Target:
    """Where the token is sent – only to the provider that could have issued it.

    GitLab: gitlab.com only with a remote on gitlab.com, a self-hosted instance only as a hosting
    of type gitlab from the config with an https address and a remote on the same host; otherwise
    (other host, no remote, two instances) refused. GitHub: api.github.com, except for a repo with
    a remote on GitHub Enterprise from the config (same token format) – refused there.
    `allow_http_hosts` does not apply here."""
    official = Target(provider, provider.host, None, f"https://{provider.host}{provider.path}")
    if not provider.issuer:
        return official
    hosts = _remote_hosts(repo)
    own = {
        forge_web_host(f): f
        for f in config.forges
        if f.enabled and f.type == provider.forge_type and forge_web_host(f) != provider.web_host
    }
    if provider.issuer == "public":
        for host in hosts:
            if (forge := own.get(host)) is not None:
                raise LivenessRefused(
                    f"The repo has a remote on {host}, your GitHub Enterprise ({forge.name}) – the token may come from there, so it is not sent to {provider.host}. Nothing was sent, check it by hand on your instance."
                )
        return official
    candidates: list[Target] = []
    for host in hosts:
        if host == provider.web_host:
            candidates.append(official)
            continue
        forge = own.get(host)
        if forge is None or not forge.url:
            continue
        parts = urlsplit(forge.url)
        if parts.scheme != "https" or not parts.hostname:
            raise LivenessRefused(
                f"Hosting {forge.name} has an http address – the token is not sent over an unencrypted connection, nothing was sent."
            )
        candidates.append(
            Target(
                provider,
                parts.hostname.lower(),
                parts.port,
                forge.url.rstrip("/") + provider.path,
                forge=forge.name,
            )
        )
    if len({c.url for c in candidates}) != 1:
        raise _unknown_instance(provider, hosts)
    return candidates[0]


def allowed_netlocs(provider: Provider, config: Config) -> set[str]:
    """Hosts this provider's token may be sent to (official ones and your hostings)."""
    out = {provider.host}
    if provider.issuer == "remote":
        for forge in config.forges:
            if forge.type != provider.forge_type or not forge.url:
                continue
            parts = urlsplit(forge.url)
            if parts.scheme == "https" and parts.hostname:
                host = parts.hostname.lower()
                out.add(f"{host}:{parts.port}" if parts.port else host)
    return out


def prepare(repo: RepoResult, finding: Finding, config: Config, *, offline: bool) -> Plan:
    """Look up the finding's token (only now, from the working tree or a commit) and decide where it goes."""
    if offline:
        raise LivenessRefused(
            "Offline mode: checking the token needs the network, nothing was sent."
        )
    if not supports(finding):
        raise LivenessRefused(
            "Only a token from the secrets-tree and secrets-history checks can be verified."
        )
    text = _read_text(Path(repo.path), finding)
    token = _find(text, _fp(finding))
    if token is None:
        raise LivenessRefused(
            f"The token of this finding was not found, or repo-doctor cannot verify it. {UNSUPPORTED_NOTE}"
        )
    provider = identify(token.reveal())
    assert provider is not None  # noqa: S101 - `_find` returns only recognized tokens
    return Plan(
        finding_key=finding.key,
        kind=finding.kind or provider.label,
        masked=mask(token.reveal()),
        target=target_for(provider, config, repo),
        token=token,
    )


def preview(plan: Plan) -> str:
    """Preview for confirmation: exactly where the token goes and what happens to the response."""
    t = plan.target
    lines = [
        f"Token {plan.masked} ({plan.kind}) will leave this machine: it will be sent to {t.url}.",
        f"It is a single read-only request (“who am I”) to the official {t.provider.label} API; it changes nothing and does not revoke the token. No retries, a {TIMEOUT_S:g} s time limit, redirects are not followed.",
        "The token value is never saved or printed. Only the verdict is kept from the response: live / not live / cannot verify.",
    ]
    if t.provider.rate_limit:
        lines.append(
            "A GitHub App installation token (ghs_) may not call the “who am I” request, so it asks for the rate limit status instead: the answer holds only request counts, no repository or account data, and it does not count against the limit."
        )
    if t.forge:
        lines.append(
            f"{t.netloc} is your hosting {t.forge} from the repo-doctor configuration and the repo's remote is on the same host."
        )
    elif t.provider.issuer == "remote":
        lines.append(f"The repo's remote is on {t.provider.web_host}.")
    elif t.provider.issuer == "public":
        lines.append(
            f"The repo has no remote on a GitHub Enterprise from the configuration. If the token is from another GitHub Enterprise instance, cancel – it would go to {t.host}."
        )
    lines.append(
        "“Not live” neither hides the finding nor lowers its severity: a rejection can also mean an IP allowlist or a token for another instance. Rotate it anyway."
    )
    return "\n\n".join(lines)


def _headers(plan: Plan) -> dict[str, str]:
    value = plan.token.reveal()
    if plan.target.provider.auth == "private-token":
        return {"PRIVATE-TOKEN": value}
    return {"Authorization": f"Bearer {value}"}


def _check_target(target: Target, config: Config) -> None:
    parts = urlsplit(target.url)
    netloc = parts.netloc.lower()
    if (
        parts.scheme != "https"
        or netloc != target.netloc
        or netloc not in allowed_netlocs(target.provider, config)
        or parts.username is not None
    ):
        raise LivenessRefused(
            "Host {host} is neither the official {provider} API nor your hosting – nothing was sent.".format(
                host=parts.hostname or "?", provider=target.provider.label
            )
        )


def _authenticated_limit(resp: httpx.Response) -> bool:
    """The `/rate_limit` response belongs to an authenticated token: `core` limit above the anonymous limit."""
    try:
        body = json.loads(resp.content)
    except ValueError:
        return False
    resources = body.get("resources") if isinstance(body, dict) else None
    core = resources.get("core") if isinstance(resources, dict) else None
    limit = core.get("limit") if isinstance(core, dict) else None
    return type(limit) is int and limit > ANONYMOUS_RATE_LIMIT


def _verdict(target: Target, resp: httpx.Response) -> Result:
    status = resp.status_code
    host = target.netloc
    if 300 <= status < 400:
        return Result(
            Verdict.UNKNOWN,
            f"{host} redirects elsewhere – the redirect is not followed.",
            status,
        )
    if target.provider.slack and status == 200:
        try:
            body = json.loads(resp.content)
        except ValueError:
            body = None
        ok = body.get("ok") if isinstance(body, dict) else None
        error = body.get("error") if isinstance(body, dict) else None
        if ok is True:
            return Result(Verdict.LIVE, f"{host} accepted the token.", status)
        if isinstance(error, str) and error in SLACK_DEAD:
            return Result(
                Verdict.DEAD,
                f"{host} rejected the token ({error}).",
                status,
            )
        return Result(
            Verdict.UNKNOWN,
            f"{host} gave an unexpected answer – cannot tell whether the token works.",
            status,
        )
    if target.provider.rate_limit and status == 200 and not _authenticated_limit(resp):
        return Result(
            Verdict.UNKNOWN,
            f"{host} answered as if unauthenticated – cannot tell whether the token works.",
            status,
        )
    if status == 200:
        return Result(Verdict.LIVE, f"{host} accepted the token.", status)
    if status == 401:
        return Result(Verdict.DEAD, f"{host} rejected the token (HTTP 401).", status)
    if status == 403:
        return Result(
            Verdict.UNKNOWN,
            f"{host} returned HTTP 403 – the token may work, it just lacks permission for this request.",
            status,
        )
    return Result(
        Verdict.UNKNOWN,
        f"{host} returned HTTP {status}.",
        status,
    )


async def verify(
    plan: Plan,
    config: Config,
    *,
    timeout: float = TIMEOUT_S,
    transport: httpx.AsyncBaseTransport | None = None,
) -> Result:
    """One request to the planned target. Network error, rate limit or unexpected response = cannot verify."""
    target = plan.target
    _check_target(target, config)

    async def guard(request: httpx.Request) -> None:
        # safeguard in case httpx changes the address in any way
        if request.url.scheme != "https" or request.url.netloc.decode().lower() != target.netloc:
            raise LivenessRefused("Request outside the checked host – nothing was sent.")

    headers = {"User-Agent": USER_AGENT, "Accept": "application/json", **_headers(plan)}
    try:
        async with httpx.AsyncClient(
            timeout=timeout,
            follow_redirects=False,
            trust_env=False,  # no proxies or .netrc from the environment
            verify=True,
            transport=transport,
            event_hooks={"request": [guard]},
        ) as client:
            resp = await client.get(target.url, headers=headers)
            await resp.aclose()
    except httpx.TimeoutException:
        return Result(
            Verdict.UNKNOWN,
            f"{target.netloc} did not answer within {timeout:g} s.",
        )
    except httpx.HTTPError as err:
        return Result(
            Verdict.UNKNOWN,
            f"{target.netloc} is not reachable ({type(err).__name__}).",
        )
    return _verdict(target, resp)


def apply(repo: RepoResult, finding_key: str, check_id: str, result: Result) -> Finding | None:
    """Apply the verdict to the in-memory finding: "valid" raises confidence to certain, otherwise
    nothing changes except the note. Severity is never lowered and the finding is never hidden."""
    from repo_doctor.scoring import score

    for i, f in enumerate(repo.findings):
        if f.key != finding_key or f.check_id != check_id:
            continue
        update: dict[str, object] = {"data": {**f.data, DATA_KEY: result.verdict.value}}
        if result.verdict is Verdict.LIVE:
            update["confidence"] = Confidence.CERTAIN
        new = f.model_copy(update=update)
        repo.findings[i] = new
        if repo.score is not None:
            repo.score = score(repo.findings)
        return new
    return None
