"""Git hosts (GitHub, Gitea/Forgejo, GitLab). The interface is read-only."""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path

import httpx

from repo_doctor.config import Config, ForgeConfig
from repo_doctor.forges import gitea, github, gitlab
from repo_doctor.forges.base import ConnectionReport, Forge, ForgeRepo, ForgeSnapshot
from repo_doctor.forges.tokens import TokenError, resolve_token
from repo_doctor.httpclient import HttpClient, ResponseCache, build_verify

__all__ = [
    "HTTP_NOTE",
    "ConnectionReport",
    "Forge",
    "ForgeManager",
    "ForgeRepo",
    "ForgeSnapshot",
    "ForgeUnavailable",
    "build_forge",
    "connect_forge",
    "insecure_reason",
]


HTTP_NOTE = "unencrypted connection, allowed in allow_http_hosts"


def insecure_reason(config: ForgeConfig, settings_key: str | None = None) -> str | None:
    """Error for a host with an `http://` URL whose host is not in `allow_http_hosts` (else None).

    `settings_key` is the Settings screen key from the keymap (the TUI puts it into the hint).
    """
    from urllib.parse import urlsplit

    from repo_doctor import netpolicy

    url = config.base_url
    if not netpolicy.is_http(url) or netpolicy.policy().allows_http_url(url):
        return None
    return (
        "The instance URL uses unencrypted http:// – the token would travel over the network in the clear."
        + " "
        + netpolicy.http_allow_advice(urlsplit(url).hostname, settings_key)
    )


def build_forge(
    config: ForgeConfig,
    *,
    token: str | None,
    cache: ResponseCache | None = None,
    ttl: float = 900,
    transport: httpx.AsyncBaseTransport | None = None,
) -> Forge:
    verify = build_verify(config.verify_tls, config.ca_bundle)

    def client(base_url: str, headers: dict[str, str]) -> HttpClient:
        return HttpClient(
            base_url=base_url,
            headers=headers,
            namespace=f"forge:{config.name}",
            cache=cache,
            ttl=ttl,
            verify=verify,
            transport=transport,
        )

    if config.type == "github":
        return github.GitHubForge(
            config,
            client(github.api_base(config.url), github.auth_headers(token)),
            authenticated=bool(token),
        )
    if config.type in ("gitea", "forgejo"):
        return gitea.GiteaForge(
            config,
            client(gitea.api_base(config.base_url), gitea.auth_headers(token)),
            authenticated=bool(token),
        )
    return gitlab.GitLabForge(
        config,
        client(gitlab.api_base(config.url), gitlab.auth_headers(token)),
        authenticated=bool(token),
    )


class ForgeUnavailable(Exception):
    """The host cannot be used (unencrypted http, the token cannot be obtained, TLS error)."""


def connect_forge(
    config: ForgeConfig,
    *,
    cache: ResponseCache | None = None,
    ttl: float = 900,
    transport: httpx.AsyncBaseTransport | None = None,
) -> Forge:
    """One host with a token from the configuration. Error = `ForgeUnavailable` with the reason."""
    if reason := insecure_reason(config):
        raise ForgeUnavailable(reason)
    try:
        token = resolve_token(config)
    except TokenError as err:
        raise ForgeUnavailable(f"token: {err}") from err
    try:
        return build_forge(
            config,
            token=token.reveal() if token else None,
            cache=cache,
            ttl=ttl,
            transport=transport,
        )
    except OSError as err:  # e.g. a non-existent ca_bundle
        raise ForgeUnavailable(f"TLS: {err}") from err


@dataclass
class ForgeManager:
    """Connected hosts. A host whose token cannot be obtained is `unavailable` (with the reason)."""

    forges: dict[str, Forge] = field(default_factory=dict)
    unavailable: dict[str, str] = field(default_factory=dict)

    @classmethod
    def from_config(
        cls,
        config: Config,
        *,
        cache_dir: Path | None = None,
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> ForgeManager:
        mgr = cls()
        cache = ResponseCache(cache_dir) if cache_dir else ResponseCache()
        ttl = config.limits.http_cache_minutes * 60
        for fc in config.forges:
            if not fc.enabled:
                continue
            try:
                mgr.forges[fc.name] = connect_forge(fc, cache=cache, ttl=ttl, transport=transport)
            except ForgeUnavailable as err:
                mgr.unavailable[fc.name] = str(err)
        return mgr

    async def aclose(self) -> None:
        for forge in self.forges.values():
            await forge.client.aclose()
