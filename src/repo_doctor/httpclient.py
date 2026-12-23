"""Async HTTP client: limited concurrency, cache with TTL and ETag, pagination, rate limit.

Never logs or caches headers (so no tokens either). Errors carry only the URL without the query.
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import logging
import os
import ssl
import time
from collections.abc import Awaitable, Callable, Mapping
from dataclasses import dataclass
from email.utils import parsedate_to_datetime
from pathlib import Path
from typing import Any

import httpx

from repo_doctor import __version__, netpolicy
from repo_doctor.masking import redact
from repo_doctor.paths import ensure_private_dir

log = logging.getLogger(__name__)

USER_AGENT = f"repo-doctor/{__version__} (+https://github.com/Icenux/repo-doctor)"


class HttpError(Exception):
    def __init__(
        self, message: str, *, status: int | None = None, url: str = "", detail: str = ""
    ) -> None:
        self.status = status
        self.url = url.split("?", 1)[0]
        # hosting message from the error body (e.g. why the organization rejected the token), redacted
        self.detail = redact(detail)
        super().__init__(redact(message))


class AuthError(HttpError):
    """401 – invalid or expired token."""


class ForbiddenError(HttpError):
    """403 – the token lacks permission."""


class NotFoundError(HttpError):
    """404."""


class RateLimitError(HttpError):
    """Rate limit exhausted and waiting would take too long."""


# Transient failures (network errors, timeouts, 502/503/504) are retried after these pauses.
RETRY_DELAYS: tuple[float, ...] = (0.5, 2.0)
RETRY_STATUS = frozenset({502, 503, 504})
IDEMPOTENT = frozenset({"GET", "HEAD", "OPTIONS"})


class UnavailableError(HttpError):
    """Instance unavailable (network, TLS, timeout, 5xx)."""


class InsecureHostError(HttpError):
    """Request over unencrypted http to a host that is not in `allow_http_hosts`."""


@dataclass
class CachedResponse:
    status: int
    body: Any
    etag: str | None
    ts: float
    link_next: str | None = None


class ResponseCache:
    """Response cache in memory and optionally on disk (JSON files, mode 0600)."""

    def __init__(self, directory: Path | None = None) -> None:
        self.directory = directory
        self._mem: dict[str, CachedResponse] = {}

    @staticmethod
    def key(namespace: str, method: str, url: str, body: bytes | None = None) -> str:
        h = hashlib.sha256()
        for part in (namespace, method, url):
            h.update(part.encode())
            h.update(b"\0")
        if body:
            h.update(body)
        return h.hexdigest()

    def get(self, key: str) -> CachedResponse | None:
        if key in self._mem:
            return self._mem[key]
        if self.directory is None:
            return None
        file = self.directory / f"{key}.json"
        try:
            data = json.loads(file.read_text("utf-8"))
            entry = CachedResponse(**data)
        except (OSError, ValueError, TypeError):
            return None
        self._mem[key] = entry
        return entry

    def set(self, key: str, entry: CachedResponse) -> None:
        self._mem[key] = entry
        if self.directory is None:
            return
        try:
            ensure_private_dir(self.directory)
            file = self.directory / f"{key}.json"
            tmp = file.with_suffix(".tmp")
            fd = os.open(tmp, os.O_CREAT | os.O_WRONLY | os.O_TRUNC, 0o600)
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                fh.write(json.dumps(entry.__dict__))
            tmp.replace(file)
        except OSError as err:  # pragma: no cover - the cache is only an optimisation
            log.debug("cannot write cache: %s", err)


SENSITIVE_HEADERS = ("authorization", "private-token", "job-token", "cookie")


def _origin(url: httpx.URL) -> tuple[str, str, int | None]:
    return (url.scheme, url.host, url.port)


def _parse_link_next(header: str | None) -> str | None:
    if not header:
        return None
    for part in header.split(","):
        section = part.split(";")
        if len(section) < 2:
            continue
        url = section[0].strip().strip("<>")
        if any(s.strip() in ('rel="next"', "rel=next") for s in section[1:]):
            return url
    return None


def _error_detail(resp: httpx.Response) -> str:
    """Message from the API error body (`message`), shortened; empty if the body is not JSON."""
    try:
        body = resp.json()
    except ValueError:
        return ""
    message = body.get("message") if isinstance(body, dict) else None
    if message is None:
        return ""
    text = message if isinstance(message, str) else json.dumps(message, ensure_ascii=False)
    return " ".join(text.split())[:300]


def build_verify(verify_tls: bool, ca_bundle: str | None) -> bool | ssl.SSLContext:
    if ca_bundle:
        from repo_doctor.paths import expand_path

        return ssl.create_default_context(cafile=str(expand_path(ca_bundle)))
    return verify_tls


class HttpClient:
    def __init__(
        self,
        *,
        base_url: str = "",
        headers: Mapping[str, str] | None = None,
        namespace: str = "public",
        cache: ResponseCache | None = None,
        ttl: float = 900,
        timeout: float = 15.0,
        max_concurrency: int = 8,
        verify: bool | ssl.SSLContext = True,
        max_rate_wait: float = 30.0,
        sleep: Callable[[float], Awaitable[None]] = asyncio.sleep,
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        self.namespace = namespace
        self.cache = cache or ResponseCache()
        self.ttl = ttl
        # True = a cached response is not returned without a request (the ETag checks it cheaply),
        # it is still stored; a scan of a single repo wants fresh hosting state (#300)
        self.revalidate = False
        self.max_rate_wait = max_rate_wait
        self._sleep = sleep
        self._sem = asyncio.Semaphore(max_concurrency)
        self._origin = _origin(httpx.URL(base_url)) if base_url else None
        self._client = httpx.AsyncClient(
            base_url=base_url,
            headers={"User-Agent": USER_AGENT, "Accept": "application/json", **(headers or {})},
            timeout=timeout,
            verify=verify,
            follow_redirects=True,
            transport=transport,
            event_hooks={"request": [self._guard_credentials]},
        )

    async def _guard_credentials(self, request: httpx.Request) -> None:
        """Credential headers may only go to the hosting origin (not elsewhere after a redirect).

        On a redirect to a foreign origin httpx strips only `Authorization`, not e.g. GitLab's
        `PRIVATE-TOKEN` – so we guard it ourselves on every request.
        """
        if request.url.scheme == "http" and not netpolicy.policy().allows_host(request.url.host):
            # Unencrypted http only to hosts from `allow_http_hosts` – this applies to redirects too,
            # so neither the token nor other data ever leave over http elsewhere.
            raise InsecureHostError(
                f"http://{request.url.host} is not in allow_http_hosts – unencrypted connection refused",
                url=str(request.url),
            )
        if self._origin is not None and _origin(request.url) != self._origin:
            for name in SENSITIVE_HEADERS:
                request.headers.pop(name, None)
        self.last_headers: httpx.Headers = httpx.Headers()

    async def __aenter__(self) -> HttpClient:
        return self

    async def __aexit__(self, *exc: object) -> None:
        await self.aclose()

    async def aclose(self) -> None:
        await self._client.aclose()

    def _url(self, url: str) -> str:
        return str(self._client.build_request("GET", url).url)

    async def _send(
        self, method: str, url: str, *, headers: dict[str, str], content: bytes | None
    ) -> httpx.Response:
        attempts = 0
        failures = 0
        idempotent = method.upper() in IDEMPOTENT
        while True:
            attempts += 1
            try:
                async with self._sem:
                    resp = await self._client.request(method, url, headers=headers, content=content)
            except httpx.HTTPError as err:
                # A short network hiccup (DNS, a dropped connection among many parallel requests)
                # must not mark the whole repo's hosting as unavailable: retry with a pause.
                # Non-idempotent requests only when the request surely did not leave (connect).
                retry = idempotent or isinstance(err, httpx.ConnectError | httpx.ConnectTimeout)
                if retry and failures < len(RETRY_DELAYS):
                    await self._sleep(RETRY_DELAYS[failures])
                    failures += 1
                    continue
                if isinstance(err, httpx.TimeoutException):
                    raise UnavailableError(
                        "timeout while requesting {url}".format(url=url.split("?")[0]), url=url
                    ) from err
                raise UnavailableError(
                    "unavailable: {error} ({url})".format(
                        error=type(err).__name__, url=url.split("?")[0]
                    ),
                    url=url,
                ) from err
            if idempotent and resp.status_code in RETRY_STATUS and failures < len(RETRY_DELAYS):
                await resp.aclose()
                await self._sleep(RETRY_DELAYS[failures])
                failures += 1
                continue
            wait = self._rate_limit_wait(resp)
            if wait is None:
                return resp
            if wait > self.max_rate_wait or attempts > 2:
                raise RateLimitError(
                    f"rate limit exhausted (next attempt in {wait:.0f} s)",
                    status=resp.status_code,
                    url=url,
                )
            await self._sleep(wait)

    @staticmethod
    def _rate_limit_wait(resp: httpx.Response) -> float | None:
        remaining = resp.headers.get("x-ratelimit-remaining") or resp.headers.get(
            "ratelimit-remaining"
        )
        limited = resp.status_code == 429 or (resp.status_code == 403 and remaining == "0")
        if not limited:
            return None
        retry_after = resp.headers.get("retry-after")
        if retry_after:
            try:
                return max(0.0, float(retry_after))
            except ValueError:
                try:
                    return max(0.0, parsedate_to_datetime(retry_after).timestamp() - time.time())
                except (TypeError, ValueError):
                    return 60.0
        reset = resp.headers.get("x-ratelimit-reset") or resp.headers.get("ratelimit-reset")
        if reset and reset.isdigit():
            value = int(reset)
            return max(0.0, value - time.time()) if value > 1_000_000_000 else float(value)
        return 60.0

    @staticmethod
    def _raise_for(resp: httpx.Response, url: str) -> None:
        status = resp.status_code
        if status < 400:
            return
        short = url.split("?")[0]
        if status == 401:
            raise AuthError("invalid or expired token (401)", status=status, url=url)
        if status == 403:
            detail = _error_detail(resp)
            raise ForbiddenError(
                f"access denied (403) – {short}" + (f": {detail}" if detail else ""),
                status=status,
                url=url,
                detail=detail,
            )
        if status == 404:
            # `detail` (API message) is only for code, it does not belong in the error text – 404 is a normal state
            raise NotFoundError(
                f"not found (404) – {short}",
                status=status,
                url=url,
                detail=_error_detail(resp),
            )
        if status >= 500:
            raise UnavailableError(
                f"server error {status} – {short}",
                status=status,
                url=url,
            )
        detail = _error_detail(resp)
        raise HttpError(
            f"HTTP {status} – {short}" + (f": {detail}" if detail else ""), status=status, url=url
        )

    async def request_json(
        self,
        method: str,
        url: str,
        *,
        params: Mapping[str, str | int] | None = None,
        json_body: Any = None,
        ttl: float | None = None,
    ) -> tuple[Any, str | None]:
        """Return (body, next page url). Responses are cached by TTL and revalidated with the ETag."""
        full = self._url(url)
        if params:
            full = str(httpx.URL(full).copy_merge_params(dict(params)))
        content = json.dumps(json_body, sort_keys=True).encode() if json_body is not None else None
        key = self.cache.key(self.namespace, method, full, content)
        ttl = self.ttl if ttl is None else ttl
        cached = self.cache.get(key)
        now = time.time()
        if cached and ttl > 0 and not self.revalidate and now - cached.ts < ttl:
            return cached.body, cached.link_next
        headers: dict[str, str] = {}
        if content is not None:
            headers["Content-Type"] = "application/json"
        if cached and cached.etag and method == "GET":
            headers["If-None-Match"] = cached.etag
        resp = await self._send(method, full, headers=headers, content=content)
        self.last_headers = resp.headers
        if resp.status_code == 304 and cached:
            cached.ts = now
            self.cache.set(key, cached)
            return cached.body, cached.link_next
        self._raise_for(resp, full)
        try:
            body = resp.json() if resp.content else None
        except ValueError as err:
            raise HttpError(
                "invalid JSON response – {url}".format(url=full.split("?")[0]), url=full
            ) from err
        link_next = _parse_link_next(resp.headers.get("link"))
        if ttl > 0:
            self.cache.set(
                key,
                CachedResponse(resp.status_code, body, resp.headers.get("etag"), now, link_next),
            )
        return body, link_next

    async def get_json(
        self, url: str, *, params: Mapping[str, str | int] | None = None, ttl: float | None = None
    ) -> Any:
        body, _ = await self.request_json("GET", url, params=params, ttl=ttl)
        return body

    async def post_json(self, url: str, payload: Any, *, ttl: float | None = None) -> Any:
        body, _ = await self.request_json("POST", url, json_body=payload, ttl=ttl)
        return body

    async def paginate(
        self,
        url: str,
        *,
        params: Mapping[str, str | int] | None = None,
        max_pages: int = 50,
        items_key: str | None = None,
        ttl: float | None = None,
    ) -> list[Any]:
        """Walk the pages following the Link header (rel="next")."""
        items: list[Any] = []
        next_url: str | None = url
        next_params = params
        for _page in range(max_pages):
            if next_url is None:
                break
            body, link = await self.request_json("GET", next_url, params=next_params, ttl=ttl)
            page = body.get(items_key, []) if items_key and isinstance(body, dict) else body
            if not isinstance(page, list):
                break
            items.extend(page)
            if (
                link is not None
                and self._origin is not None
                and _origin(httpx.URL(link)) != self._origin
            ):
                break  # we do not follow pagination off the hosting
            next_url, next_params = link, None
        return items
