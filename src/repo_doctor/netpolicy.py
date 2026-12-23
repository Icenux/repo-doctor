"""Which hosts repo-doctor may contact over unencrypted `http://` (option `allow_http_hosts`).

The default is an empty list: network only over `https` and `ssh`. In the global configuration
the user can allow `http` for specific hosts – typically a self-hosted Forgejo on a Tailscale
network, where the VPN provides encryption. The rules apply to git (fetch, clone, ls-remote)
and to the hosting HTTP APIs. A foreign repo cannot allow `http` for itself (`.repo-doctor.toml`
does not know the option).

A list entry is one of:
- an exact hostname (`git.example.ts.net`),
- a wildcard prefix `*.` for subdomains (`*.ts.net` – matches `a.ts.net`, not `ts.net`),
- an IPv4/IPv6 address (`100.101.102.103`, `fd7a:115c:a1e0::1`),
- a network in CIDR notation (`100.64.0.0/10`).

No port is given; an entry applies to any port of the host.
"""

from __future__ import annotations

import ipaddress
import re
import threading
from collections.abc import Iterable
from dataclasses import dataclass
from urllib.parse import urlsplit

IPAddress = ipaddress.IPv4Address | ipaddress.IPv6Address
IPNetwork = ipaddress.IPv4Network | ipaddress.IPv6Network

_LABEL = re.compile(r"^(?!-)[a-z0-9-]{1,63}(?<!-)$")
# Looks like a numeric address (e.g. `100.1`, `0x64.1`) but is not standard IP notation –
# curl/git convert such a "hostname" to an IP in their own way, so we never accept it.
_NUMERIC_LIKE = re.compile(r"^(0x[0-9a-f]+|[0-9]+)(\.(0x[0-9a-f]+|[0-9]+))*$")


def normalize_host(host: str) -> str | IPAddress | None:
    """Bring a host from a URL into a comparable form: an IP address, or a lowercase punycode hostname.

    Return None for an empty or invalid host and for non-standard numeric notations.
    """
    host = host.strip()
    if host.startswith("[") and host.endswith("]"):
        host = host[1:-1]
    if not host:
        return None
    try:
        return ipaddress.ip_address(host.split("%", 1)[0])
    except ValueError:
        pass
    host = host.rstrip(".").lower()
    if not host or ":" in host:
        return None
    try:
        host = host.encode("idna").decode("ascii")
    except UnicodeError:
        return None
    if _NUMERIC_LIKE.fullmatch(host):
        return None
    labels = host.split(".")
    if not all(_LABEL.fullmatch(label) for label in labels):
        return None
    return host


@dataclass(frozen=True)
class HostRule:
    kind: str  # "host" | "suffix" | "ip" | "net"
    value: str | IPAddress | IPNetwork
    text: str

    def matches(self, host: str | IPAddress) -> bool:
        if isinstance(host, str):
            if self.kind == "host":
                return host == self.value
            if self.kind == "suffix":
                return host.endswith("." + str(self.value))
            return False
        if self.kind == "ip":
            return host == self.value
        if self.kind == "net":
            net = self.value
            assert isinstance(net, ipaddress.IPv4Network | ipaddress.IPv6Network)  # noqa: S101
            return host.version == net.version and host in net
        return False


def parse_rule(entry: str) -> HostRule:
    """Validate and convert an `allow_http_hosts` entry. The error is a sentence for the user."""
    text = entry.strip()
    if not text:
        raise ValueError("empty entry")
    if "://" in text:
        raise ValueError(f"{text!r}: give a host only, not a URL")
    if text in ("*", "*.", "*.*"):
        raise ValueError(f"{text!r}: a wildcard for all hosts is not allowed")
    if "/" in text:
        try:
            net = ipaddress.ip_network(text, strict=False)
        except ValueError as err:
            raise ValueError(f"{text!r}: invalid CIDR network") from err
        if net.prefixlen == 0:
            raise ValueError(f"{text!r}: a network covering the whole internet is not allowed")
        return HostRule("net", net, text)
    if "*" in text:
        if not text.startswith("*.") or "*" in text[2:]:
            raise ValueError(f"{text!r}: the wildcard can only be used as the prefix `*.`")
        domain = normalize_host(text[2:])
        if not isinstance(domain, str):
            raise ValueError(f"{text!r}: invalid domain after `*.`")
        if "." not in domain:
            raise ValueError(f"{text!r}: `*.` must be followed by a domain, not a whole TLD")
        return HostRule("suffix", domain, text)
    bare = text[1:-1] if text.startswith("[") and text.endswith("]") else text
    if re.fullmatch(r"[^:]+:\d+", bare) or re.fullmatch(r"\[.+\]:\d+", text):
        raise ValueError(f"{text!r}: do not give a port (the entry applies to all ports)")
    host = normalize_host(text)
    if host is None:
        raise ValueError(f"{text!r}: invalid hostname or IP address")
    if isinstance(host, str):
        return HostRule("host", host, text)
    return HostRule("ip", host, text)


def validate_entries(entries: Iterable[str]) -> list[str]:
    """For the pydantic validator: return the cleaned entries, or raise ValueError."""
    out: list[str] = []
    for entry in entries:
        parse_rule(entry)
        out.append(entry.strip())
    return out


class HttpHostPolicy:
    def __init__(self, entries: Iterable[str] = ()) -> None:
        self.rules = [parse_rule(e) for e in entries]

    def __bool__(self) -> bool:
        return bool(self.rules)

    def allows_host(self, host: str | None) -> bool:
        if not host or not self.rules:
            return False
        norm = normalize_host(host)
        if norm is None:
            return False
        return any(rule.matches(norm) for rule in self.rules)

    def allows_http_url(self, url: str) -> bool:
        """May repo-doctor contact this URL over `http://`? (other schemes → False)"""
        try:
            parts = urlsplit(url.strip())
            host = parts.hostname
        except ValueError:
            return False
        return parts.scheme.lower() == "http" and self.allows_host(host)


_LOCK = threading.Lock()
_policy = HttpHostPolicy()


def configure(entries: Iterable[str]) -> None:
    """Set the rules from the global configuration (CLI and TUI when loading the configuration)."""
    global _policy
    policy = HttpHostPolicy(entries)
    with _LOCK:
        _policy = policy


def policy() -> HttpHostPolicy:
    with _LOCK:
        return _policy


def is_http(url: str) -> bool:
    return url.strip().lower().startswith("http://")


def http_allowed_for(urls: Iterable[str]) -> bool:
    """Allow `http` for a git command that may connect to these URLs?

    Only if at least one URL is `http://` and **all** `http://` URLs have a host from the list.
    URLs over https/ssh do not need the list – they stay encrypted (redirects are not followed
    for commands with http allowed, so they cannot "switch" to http).
    """
    pol = policy()
    http_urls = [u for u in urls if is_http(u)]
    return bool(http_urls) and all(pol.allows_http_url(u) for u in http_urls)


def http_allow_advice(host: str | None = None, settings_key: str | None = None) -> str:
    """Common advice on allowing unencrypted http for a host (`insecure_reason` and SSH/git messages).

    `host` is the value to enter (without a port and without `http://`), `settings_key` the key
    of the Settings screen from the keymap (the CLI has none, then `config.toml` is referenced).
    """
    what = f"host {host}" if host else "its host"
    where = f"in Settings (key {settings_key})" if settings_key else "in Settings or in config.toml"
    return f"If the server is on a trusted network (Tailscale), add {what} to the “Hosts with unencrypted http allowed” field (allow_http_hosts) {where}. Enter only the host, without a port and without http://."
