"""Clear messages for typical git SSH errors.

`explain_ssh_error` is a pure function of stderr and the remote URL – it runs nothing and never
puts a password or token from the URL into the result (only host, port and a safe user name).
"""

from __future__ import annotations

import re
from collections.abc import Callable
from typing import TYPE_CHECKING

from repo_doctor.forges.urls import parse_remote
from repo_doctor.masking import redact
from repo_doctor.netpolicy import http_allow_advice

if TYPE_CHECKING:
    from repo_doctor.config import ForgeConfig
    from repo_doctor.forges.base import Forge

_HOST_KEY = re.compile(r"Host key verification failed|No \w+ host key is known", re.I)
_PUBLICKEY = re.compile(r"Permission denied \(publickey", re.I)
_UNREACHABLE = re.compile(
    r"Could not resolve hostname|Connection timed out|Connection refused|"
    r"Operation timed out|No route to host|Network is unreachable",
    re.I,
)
_PROTOCOL = re.compile(r"transport '([A-Za-z0-9+.-]{1,32})' not allowed")
_SAFE_HOST = re.compile(r"^[A-Za-z0-9.-]{1,253}$|^\[[0-9A-Fa-f:.]+\]$")
_SAFE_USER = re.compile(r"^[A-Za-z0-9._-]{1,32}$")

PUBLICKEY_MSG = "The server rejected the SSH key. Check that the key is added to your hosting account, and possibly `core.sshCommand` / `~/.ssh/config`."
UNREACHABLE_MSG = "The server is not reachable (network, VPN/Tailscale, port)."


def _ssh_target(url: str | None) -> str:
    """`ssh [-p port] user@host` for a manual first connection (without passwords and tokens)."""
    remote = parse_remote(url) if url else None
    host = remote.host if remote and remote.host else None
    if host is None or not _SAFE_HOST.match(host):
        return "ssh git@<server>"
    # user only for SSH URLs – with https the userinfo typically holds a token
    user = (
        remote.user
        if remote and remote.scheme == "ssh" and remote.user and _SAFE_USER.match(remote.user)
        else "git"
    )
    port = f"-p {remote.port} " if remote and remote.port else ""
    return f"ssh {port}{user}@{host}"


def explain_ssh_error(stderr: str, url: str | None = None) -> str | None:
    """Message with steps for a known SSH error (or a disallowed protocol), otherwise None."""
    if m := _PROTOCOL.search(stderr):
        msg = f"The remote uses the disallowed protocol {m.group(1)}; for security reasons repo-doctor does not fetch over it (https and ssh are allowed)."
        if m.group(1) == "http":
            remote = parse_remote(url) if url else None
            host = remote.host if remote and remote.host and _SAFE_HOST.match(remote.host) else None
            msg += " " + http_allow_advice(host)
        return msg
    if _HOST_KEY.search(stderr):
        return f"You do not know this server yet. Connect to it once by hand: `{_ssh_target(url)}` and confirm the key fingerprint. Then try again."
    if _PUBLICKEY.search(stderr):
        return PUBLICKEY_MSG
    if _UNREACHABLE.search(stderr):
        return UNREACHABLE_MSG
    return None


def friendly_git_error(stderr: str, url: str | None = None) -> str:
    """The explained message, or the original (redacted) text when the error is unknown."""
    return explain_ssh_error(stderr, url) or redact(stderr)


def _ls_remote(url: str) -> None:
    from repo_doctor.gitwrap import Git

    Git.ls_remote(url)


# SSH probe for the "connection test"; tests replace it so they never touch the network.
run_probe: Callable[[str], None] = _ls_remote


def probe_ssh(url: str) -> str | None:
    """Try `git ls-remote` over SSH; return a message if it fails at the SSH layer."""
    from repo_doctor.gitwrap import GitError

    try:
        run_probe(url)
    except GitError as err:
        return explain_ssh_error(err.stderr, url)
    return None


async def forge_ssh_warning(forge: Forge, config: ForgeConfig) -> str | None:
    """When cloning over SSH, also verify SSH to the hosting (using the first repo's URL)."""
    import asyncio

    from repo_doctor.httpclient import HttpError

    if config.clone_protocol != "ssh":
        return None
    try:
        repos = await forge.list_repos()
    except HttpError:
        return None
    url = next((r.clone_ssh for r in repos if r.clone_ssh), None)
    if url is None:
        return None
    hint = await asyncio.to_thread(probe_ssh, url)
    return f"SSH: {hint}" if hint else None
