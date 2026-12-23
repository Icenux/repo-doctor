"""Upgrade vulnerable dependencies in lockfiles (fix for `deps-vulnerable`, #71).

repo-doctor works right after installation, without other tools: it rewrites the lockfile itself,
in pure Python, taking versions, hashes and URLs from registry metadata (PyPI, npm). No `uv`, `npm`
or other program is run (guarded by `tests/test_no_external_tools.py`).

The rewrite is deliberately cautious: it changes only the version of one dependency and refuses
anything that would require re-resolving the dependency tree (different dependencies of the new
version, constraints from other packages, unusual format, private registry…). A refusal carries a
reason for the user. For `uv.lock` the output format is verified against the old version of the
same package, so nothing we cannot reproduce is ever written.
"""

from __future__ import annotations

import asyncio
import re
from dataclasses import dataclass, field
from pathlib import PurePosixPath
from typing import Any, Protocol

from repo_doctor.gitwrap import Git
from repo_doctor.httpclient import HttpClient, HttpError

PYPI_URL = "https://pypi.org/pypi/{name}/{version}/json"
NPM_URL = "https://registry.npmjs.org/{name}/{version}"

# lockfile → ecosystem
SUPPORTED: dict[str, str] = {"uv.lock": "PyPI", "package-lock.json": "npm"}

_NAME = re.compile(r"^@?[A-Za-z0-9][A-Za-z0-9._~/-]*$")
_VERSION = re.compile(r"^[A-Za-z0-9][A-Za-z0-9.+!_~-]*$")


class Refused(Exception):
    """The lockfile cannot be rewritten safely; the message is the reason for the user."""


class RegistryError(Exception):
    """The registry did not respond (network, nonexistent version)."""


class Registry(Protocol):
    def pypi_version(self, name: str, version: str) -> dict[str, Any]: ...

    def npm_version(self, name: str, version: str) -> dict[str, Any]: ...


class HttpRegistry:
    """Version metadata from public registries (shares the cache and network rules with the other checks)."""

    def __init__(self, ttl: float = 900) -> None:
        self.ttl = ttl

    def _get(self, url: str) -> dict[str, Any]:
        async def go() -> Any:
            async with HttpClient(namespace="public", ttl=self.ttl) as client:
                return await client.get_json(url)

        try:
            body = asyncio.run(go())
        except HttpError as err:
            raise RegistryError(str(err)) from err
        if not isinstance(body, dict):
            raise RegistryError("unexpected registry response")
        return body

    def pypi_version(self, name: str, version: str) -> dict[str, Any]:
        return self._get(PYPI_URL.format(name=name, version=version))

    def npm_version(self, name: str, version: str) -> dict[str, Any]:
        return self._get(NPM_URL.format(name=name.replace("/", "%2F"), version=version))


@dataclass(frozen=True)
class Target:
    """A vulnerable dependency and the version in which it is fixed."""

    name: str
    version: str  # current (vulnerable)
    fixed_in: str


@dataclass
class LockUpdate:
    path: str
    old: str
    content: str | None = None  # new lockfile; None = nothing changed / failed
    upgraded: dict[str, tuple[str, str]] = field(default_factory=dict)  # name → (old, new)
    unresolved: list[tuple[str, str]] = field(default_factory=list)  # (dependency, reason)
    error: str | None = None


def supported(lock_path: str) -> bool:
    return PurePosixPath(lock_path).name in SUPPORTED


def valid_target(name: str, fixed_in: str) -> bool:
    return bool(_NAME.match(name) and _VERSION.match(fixed_in))


def update_lock(
    git: Git,
    head: str,
    lock_path: str,
    targets: list[Target],
    *,
    registry: Registry | None = None,
) -> LockUpdate:
    """Upgrade the lockfile to fixed versions. Reads only from git and the registry, changes nothing in the repo."""
    from repo_doctor.lockfiles import npm, pypi

    raw = git.show_file(head, lock_path)
    old = raw.decode("utf-8", "replace") if raw is not None else ""
    update = LockUpdate(path=lock_path, old=old)
    eco = SUPPORTED.get(PurePosixPath(lock_path).name)
    if raw is None or eco is None:
        update.error = "the lockfile cannot be processed"
        return update
    registry = registry or HttpRegistry()
    text = old
    for t in targets:
        label = f"{t.name} {t.version}"
        if not valid_target(t.name, t.fixed_in):
            update.unresolved.append((label, "invalid name or version"))
            continue
        try:
            text, new = (npm.update if eco == "npm" else pypi.update)(text, t, registry)
        except Refused as why:
            update.unresolved.append((label, str(why)))
        except RegistryError as err:
            update.unresolved.append((label, f"the registry did not respond: {err}"))
        else:
            update.upgraded[t.name] = (t.version, new)
    if update.upgraded and text != old:
        update.content = text
    return update
