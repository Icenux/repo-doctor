"""Public repo with infrastructure configuration (private IPs, Tailscale, inventories)."""

from __future__ import annotations

import ipaddress
import re
from pathlib import PurePosixPath

from repo_doctor.checks.base import Check, RepoContext, SkipCheck, register
from repo_doctor.models import Category, Finding, Severity
from repo_doctor.secrets_scan import LOCKFILES

IPV4 = re.compile(r"(?<![\d.])(\d{1,3}(?:\.\d{1,3}){3})(?![\d.])")
TS_HOST = re.compile(r"\b[a-z0-9-]+(?:\.[a-z0-9-]+)*\.ts\.net\b", re.IGNORECASE)
TAILSCALE_NET = ipaddress.ip_network("100.64.0.0/10")
# Only truly private ranges (RFC 1918) – `is_private` also includes masks, documentation ranges etc.
PRIVATE_NETS = tuple(
    ipaddress.ip_network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")
)
TAILSCALE_V6 = re.compile(r"(?i)\bfd7a:115c:a1e0:[0-9a-f:]+")
ULA_V6 = re.compile(r"(?i)(?<![0-9a-f:])fd[0-9a-f]{2}:[0-9a-f]{1,4}:[0-9a-f:]+")
CONFIG_EXT = frozenset(
    {
        ".yml",
        ".yaml",
        ".ini",
        ".cfg",
        ".conf",
        ".toml",
        ".json",
        ".env",
        ".tf",
        ".tfvars",
        ".hcl",
        ".properties",
        ".sh",
        ".nix",
    }
)
INFRA_NAMES = re.compile(
    r"(?i)^(inventory([._-].*)?|hosts(\.ya?ml|\.ini)?|.*\.tfstate(\.backup)?|kubeconfig|ssh_config|wg\d*\.conf|"
    r"docker-compose.*\.ya?ml|compose\.ya?ml|ansible\.cfg)$"
)


def classify_ip(raw: str) -> str | None:
    try:
        ip = ipaddress.IPv4Address(raw)
    except ValueError:
        return None
    if ip in TAILSCALE_NET:
        return "100.x addresses (Tailscale)"
    if any(ip in net for net in PRIVATE_NETS):
        return "private IP addresses"
    return None


def scan_infra(text: str) -> set[str]:
    kinds: set[str] = set()
    for m in IPV4.finditer(text):
        kind = classify_ip(m.group(1))
        if kind:
            kinds.add(kind)
    if TAILSCALE_V6.search(text):
        kinds.add("fd7a:115c:a1e0:: addresses (Tailscale)")
    elif ULA_V6.search(text):
        kinds.add("private IPv6 (ULA)")
    if TS_HOST.search(text):
        kinds.add("hostname *.ts.net")
    return kinds


@register
class PublicSensitive(Check):
    id = "public-sensitive"
    title = "Public repo contains infrastructure configuration"
    severity = Severity.HIGH
    category = Category.SECURITY
    network = True  # visibility comes from the hosting

    def run(self, repo: RepoContext) -> list[Finding]:
        if repo.visibility == "unknown":
            raise SkipCheck("repo visibility on the hosting is unknown")
        if repo.visibility != "public":
            return []
        findings: list[Finding] = []
        for path in repo.tracked_files:
            p = PurePosixPath(path)
            if p.name in LOCKFILES:
                continue
            infra_name = bool(INFRA_NAMES.match(p.name)) or path.startswith(".ssh/")
            if not infra_name and p.suffix.lower() not in CONFIG_EXT:
                continue
            text = repo.read_text(path) or ""
            kinds = scan_infra(
                text
            )  # Terraform state is reported by env-committed even in a private repo
            if not kinds:
                continue
            findings.append(
                self.finding(
                    "public repo contains {join} · {path}".format(
                        join=", ".join(sorted(kinds)), path=path
                    ),
                    path=path,
                    key=path,
                )
            )
        return findings[:20]
