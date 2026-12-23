"""Infrastructure as code: Kubernetes / Helm, Terraform and Ansible (`iac-risks`).

Read-only. YAML via `yaml.safe_load_all` (custom tags like `!vault` are not constructed) and
traversal with node and depth limits – neither aliases (billion laughs) nor deep nesting can
overwhelm the scan, composite nodes are never converted via `str()`. Helm templates and HCL are
read line by line with simple regexes without nested quantifiers.
"""

from __future__ import annotations

import re
from collections.abc import Iterator
from pathlib import PurePosixPath
from typing import Any

import yaml

from repo_doctor.checks.base import Check, RepoContext, register
from repo_doctor.checks.docker import SECRET_NAME, looks_secret
from repo_doctor.checks.quality import _is_vendored
from repo_doctor.models import Category, Finding, Severity

MAX_FILES = 3000
MAX_FINDINGS = 50
MAX_DOCS = 200  # documents in one YAML file
MAX_NODES = 20_000  # nodes visited in one document
MAX_DEPTH = 40
MAX_LINE = 1000

Rule = tuple[Severity, str]

K8S_RULES: dict[str, Rule] = {
    "privileged": (
        Severity.MEDIUM,
        "the container runs with privileged: true (nearly root on the node)",
    ),
    "host-path": (Severity.MEDIUM, "a hostPath volume exposes the node's files"),
    "host-network": (Severity.MEDIUM, "hostNetwork: true bypasses the pod's network isolation"),
    "host-pid": (Severity.MEDIUM, "hostPID / hostIPC: true – the pod sees the node's processes"),
    "root": (
        Severity.LOW,
        "the container may run as root (runAsNonRoot: true or runAsUser > 0 is missing)",
    ),
    "no-limits": (Severity.LOW, "the container has no resources.limits (it can exhaust the node)"),
}
TF_RULES: dict[str, Rule] = {
    "open-ingress": (
        Severity.MEDIUM,
        "an ingress rule allows the whole internet (0.0.0.0/0 or ::/0)",
    ),
    "public-bucket": (
        Severity.MEDIUM,
        "the bucket or object is public (public-read, allUsers, public access block turned off)",
    ),
    "var-secret": (
        Severity.HIGH,
        "a variable default contains a secret (it stays in the repository and in the state)",
    ),
}
ANSIBLE_RULES: dict[str, Rule] = {
    "plain-secret": (
        Severity.MEDIUM,
        "a password or token in plain text – it belongs in ansible-vault",
    ),
    "no-log": (
        Severity.LOW,
        "a task handles a password without no_log: true – the value is printed to the log",
    ),
}

WORKLOADS = {"Deployment", "StatefulSet", "DaemonSet", "ReplicaSet", "Job", "ReplicationController"}


class _Tagged:
    """Value with a custom tag (`!vault`, `!Ref`…) – nothing is constructed or evaluated."""


TAGGED = _Tagged()


class _Loader(yaml.SafeLoader):
    pass


_Loader.add_multi_constructor("!", lambda _loader, _suffix, _node: TAGGED)


_BRACKETS = re.compile(r"[\[\]{}]")


def too_deep(text: str, limit: int = MAX_DEPTH) -> bool:
    """Does the text have more than `limit` nested `[`/`{` brackets? The PyYAML parser is recursive and
    quadratically slow on deeply nested input, so such a file is not parsed at all.
    Counts roughly (brackets in strings too) – ordinary YAML does not come close to the limit."""
    depth = 0
    for match in _BRACKETS.finditer(text):
        depth += 1 if match.group() in "[{" else -1
        if depth > limit:
            return True
        depth = max(depth, 0)
    return False


class _BadYaml(Exception):
    pass


def _load_all(text: str, *, strict: bool = False) -> list[Any]:
    """YAML documents; with `strict` raises `_BadYaml` when the file cannot be parsed."""
    docs: list[Any] = []
    if too_deep(text):
        return docs
    try:
        for doc in yaml.load_all(text, Loader=_Loader):
            docs.append(doc)
            if len(docs) >= MAX_DOCS:
                break
    except (yaml.YAMLError, RecursionError, ValueError, TypeError, MemoryError, OverflowError):
        if strict:
            raise _BadYaml from None
        return docs
    return docs


# Kubernetes manifest recognised by text only (YAML cannot be parsed)
_K8S_API = re.compile(r"^apiVersion\s*:", re.MULTILINE)
_K8S_KIND = re.compile(r"^kind\s*:", re.MULTILINE)


def _text(value: Any) -> str:
    if isinstance(value, str):
        return value
    if isinstance(value, int) and not isinstance(value, bool):
        return str(value)
    return ""


def _dict(value: Any) -> dict[Any, Any]:
    return value if isinstance(value, dict) else {}


def _list(value: Any) -> list[Any]:
    return value if isinstance(value, list) else []


def walk(doc: Any) -> Iterator[tuple[Any, Any, dict[Any, Any]]]:
    """Walk all (key, value, dict) triples with node and depth limits.

    Each composite node is visited only once (aliases share objects), so the cost is
    linear in the file size, not in the expanded size."""
    seen: set[int] = set()
    stack: list[tuple[Any, int]] = [(doc, 0)]
    budget = MAX_NODES
    while stack and budget > 0:
        node, depth = stack.pop()
        if not isinstance(node, (dict, list)) or id(node) in seen or depth > MAX_DEPTH:
            continue
        seen.add(id(node))
        budget -= 1
        if isinstance(node, dict):
            for key, value in node.items():
                yield key, value, node
                stack.append((value, depth + 1))
        else:
            for item in node:
                stack.append((item, depth + 1))


def _yaml_files(repo: RepoContext) -> list[str]:
    return [
        f
        for f in repo.tracked_files
        if f.lower().endswith((".yaml", ".yml")) and not _is_vendored(f)
    ][:MAX_FILES]


# --------------------------------------------------------------------------- Kubernetes


def _pod_specs(doc: dict[Any, Any]) -> list[tuple[str, dict[Any, Any]]]:
    kind = _text(doc.get("kind"))
    name = _text(_dict(doc.get("metadata")).get("name")) or kind
    spec = _dict(doc.get("spec"))
    if kind == "List":
        out: list[tuple[str, dict[Any, Any]]] = []
        for item in _list(doc.get("items"))[:MAX_DOCS]:
            if isinstance(item, dict) and item.get("kind") != "List":
                out.extend(_pod_specs(item))
        return out
    if kind == "Pod":
        return [(name, spec)]
    if kind in WORKLOADS:
        return [(name, _dict(_dict(spec.get("template")).get("spec")))]
    if kind == "CronJob":
        job = _dict(_dict(spec.get("jobTemplate")).get("spec"))
        return [(name, _dict(_dict(job.get("template")).get("spec")))]
    return []


def _non_root(ctx: dict[Any, Any]) -> bool | None:
    if ctx.get("runAsNonRoot") is True:
        return True
    user = ctx.get("runAsUser")
    if isinstance(user, int) and not isinstance(user, bool):
        return user > 0
    return None


def k8s_hits(doc: Any) -> dict[str, set[str]]:
    """{rule: {object name}} for one manifest document."""
    hits: dict[str, set[str]] = {}
    if not isinstance(doc, dict) or not _text(doc.get("apiVersion")) or not _text(doc.get("kind")):
        return hits
    for name, pod in _pod_specs(doc):
        found: set[str] = set()
        if pod.get("hostNetwork") is True:
            found.add("host-network")
        if pod.get("hostPID") is True or pod.get("hostIPC") is True:
            found.add("host-pid")
        if any(isinstance(v, dict) and "hostPath" in v for v in _list(pod.get("volumes"))):
            found.add("host-path")
        pod_ctx = _dict(pod.get("securityContext"))
        containers = [
            c
            for c in _list(pod.get("containers")) + _list(pod.get("initContainers"))
            if isinstance(c, dict)
        ]
        for container in containers:
            ctx = _dict(container.get("securityContext"))
            if ctx.get("privileged") is True:
                found.add("privileged")
            own = _non_root(ctx)
            if not (own if own is not None else _non_root(pod_ctx)):
                found.add("root")
        for container in _list(pod.get("containers")):
            if isinstance(container, dict) and not _dict(
                _dict(container.get("resources")).get("limits")
            ):
                found.add("no-limits")
        for rule in found:
            hits.setdefault(rule, set()).add(name)
    return hits


_HELM_LINE = {
    "privileged": re.compile(r"^\s*privileged:\s*true\b"),
    "host-network": re.compile(r"^\s*hostNetwork:\s*true\b"),
    "host-pid": re.compile(r"^\s*host(PID|IPC):\s*true\b"),
    "host-path": re.compile(r"^\s*(-\s*)?hostPath:"),
}


def helm_hits(text: str) -> dict[str, int]:
    """Line-based search in a Helm template (`{{ }}` is not valid YAML): {rule: first line}."""
    hits: dict[str, int] = {}
    for lineno, line in enumerate(text.splitlines(), start=1):
        if len(line) > MAX_LINE:
            continue
        for rule, pattern in _HELM_LINE.items():
            if rule not in hits and pattern.match(line):
                hits[rule] = lineno
    return hits


# --------------------------------------------------------------------------- Terraform

_TF_RESOURCE = re.compile(r'^\s*(resource|variable)\s+"([^"]+)"(\s+"([^"]+)")?\s*\{')
_TF_OPEN_CIDR = re.compile(r'"(0\.0\.0\.0/0|::/0)"')
_TF_INGRESS_BLOCK = re.compile(r"^\s*ingress\s*\{")
_TF_INGRESS_TYPE = re.compile(r'^\s*(type\s*=\s*"ingress"|direction\s*=\s*"(INGRESS|Inbound)")')
_TF_PUBLIC = re.compile(
    r'^\s*(acl\s*=\s*"public-read(-write)?"'
    r"|(block_public_acls|block_public_policy|ignore_public_acls|restrict_public_buckets)"
    r"\s*=\s*false\b"
    r'|role_entity\s*=.*"READER:allUsers"'
    r'|members?\s*=.*"(allUsers|allAuthenticatedUsers)")'
)
_TF_DEFAULT = re.compile(r'(^|[{\s])default\s*=\s*"([^"$]*)"')
_TF_INGRESS_RESOURCES = {
    "aws_security_group_rule",
    "aws_vpc_security_group_ingress_rule",
    "google_compute_firewall",
    "azurerm_network_security_rule",
}


def _strip_hcl_comment(line: str) -> str:
    stripped = line.lstrip()
    if stripped.startswith(("#", "//")):
        return ""
    return line


def terraform_hits(text: str) -> dict[str, list[tuple[int, str]]]:
    """{rule: [(line, block name)]} from line-based reading of HCL."""
    hits: dict[str, list[tuple[int, str]]] = {}
    depth = 0
    block: tuple[str, str, str] | None = None  # (resource|variable, type, name)
    block_lines: list[tuple[int, str]] = []
    ingress_depth: int | None = None
    heredoc: str | None = None

    def add(rule: str, lineno: int, name: str) -> None:
        hits.setdefault(rule, []).append((lineno, name))

    def close_block() -> None:
        if block is None:
            return
        kind, rtype, name = block
        label = f"{rtype}.{name}" if name else rtype
        if kind == "variable":
            for lineno, line in block_lines:
                m = _TF_DEFAULT.search(line)
                if m and SECRET_NAME.search(rtype) and looks_secret(rtype, m.group(2)):
                    add("var-secret", lineno, label)
            return
        egress = any(re.match(r'^\s*direction\s*=\s*"EGRESS"', line) for _n, line in block_lines)
        ingress_resource = rtype in _TF_INGRESS_RESOURCES and (
            (
                rtype in {"aws_vpc_security_group_ingress_rule", "google_compute_firewall"}
                and not egress
            )
            or any(_TF_INGRESS_TYPE.match(line) for _n, line in block_lines)
        )
        if ingress_resource:
            for lineno, line in block_lines:
                if _TF_OPEN_CIDR.search(line) or (
                    rtype == "azurerm_network_security_rule"
                    and re.match(r'^\s*source_address_prefix\s*=\s*"(\*|Internet)"', line)
                ):
                    add("open-ingress", lineno, label)
                    break

    for lineno, raw in enumerate(text.splitlines(), start=1):
        if len(raw) > MAX_LINE:
            continue
        if heredoc is not None:
            if raw.strip() == heredoc:
                heredoc = None
            continue
        line = _strip_hcl_comment(raw)
        if not line.strip():
            continue
        m = re.search(r"<<-?([A-Za-z_]+)\s*$", line)
        if m:
            heredoc = m.group(1)
        if depth == 0:
            header = _TF_RESOURCE.match(line)
            if header:
                block = (header.group(1), header.group(2), header.group(4) or "")
                block_lines = []
        if block is not None:
            block_lines.append((lineno, line))
            if block[0] == "resource":
                if _TF_INGRESS_BLOCK.match(line):
                    ingress_depth = depth
                elif ingress_depth is not None and _TF_OPEN_CIDR.search(line):
                    add("open-ingress", lineno, f"{block[1]}.{block[2]}")
                if _TF_PUBLIC.match(line):
                    add("public-bucket", lineno, f"{block[1]}.{block[2]}")
        # rough bracket counting outside strings (good enough for HCL blocks)
        code = re.sub(r'"(\\.|[^"\\])*"', '""', line)
        depth += code.count("{") - code.count("}")
        if ingress_depth is not None and depth <= ingress_depth:
            ingress_depth = None
        if depth <= 0:
            depth = 0
            if block is not None and code.count("}"):
                close_block()
                block = None
    return hits


# --------------------------------------------------------------------------- Ansible

_ANSIBLE_VAR_DIRS = ("group_vars", "host_vars", "vars", "defaults")
_PASSWORD_PARAMS = re.compile(r"(?i)^(password|passwd|login_password|.*_password|secret|token)$")


def _is_play(doc: Any) -> bool:
    return isinstance(doc, list) and any(
        isinstance(p, dict) and ("hosts" in p or "import_playbook" in p) for p in doc
    )


_INVENTORY_NAMES = frozenset({"inventory", "hosts"})
_INVENTORY_DIRS = frozenset({"inventory", "inventories"})
_INVENTORY_KEYS = frozenset({"hosts", "children", "vars"})
# free-form arguments (`mysql_user: name=app password=…`) and INI inventory lines
_KEY_VALUE = re.compile(
    r"(?:^|[ \t])([A-Za-z_][A-Za-z0-9_]*+)=(\"[^\"\n]*+\"|'[^'\n]*+'|[^\s\"']\S*+)"
)


def _inventory_path(path: str) -> bool:
    p = PurePosixPath(path)
    return p.stem.lower() in _INVENTORY_NAMES or any(d in _INVENTORY_DIRS for d in p.parts[:-1])


def _ini_inventory(path: str) -> bool:
    """Ansible inventory in INI format: `hosts`, `inventory`, `*.ini` in an inventory folder."""
    p = PurePosixPath(path)
    if _is_vendored(path):
        return False
    return p.suffix.lower() in {"", ".ini"} and _inventory_path(path)


def _is_inventory(doc: Any) -> bool:
    """YAML inventory: groups (`all:`, `web:`) with `hosts:`, `children:` or `vars:`."""
    return (
        isinstance(doc, dict)
        and bool(doc)
        and all(isinstance(v, dict) and set(map(_text, v)) & _INVENTORY_KEYS for v in doc.values())
    )


def key_values(text: str) -> dict[str, str]:
    """`key=value` from one line (without quotes around the value), line truncated to `MAX_LINE`."""
    return {m.group(1): m.group(2).strip("\"'") for m in _KEY_VALUE.finditer(text[:MAX_LINE])}


def _ansible_kind(path: str, docs: list[Any]) -> str | None:
    parts = PurePosixPath(path).parts
    if _inventory_path(path) and any(_is_inventory(d) for d in docs):
        return "vars"
    if any(p in _ANSIBLE_VAR_DIRS for p in parts[:-1]) and (
        "roles" in parts or parts[0] in {"group_vars", "host_vars"} or "inventory" in parts
    ):
        return "vars"
    if "group_vars" in parts or "host_vars" in parts:
        return "vars"
    if any(_is_play(d) for d in docs):
        return "playbook"
    if "tasks" in parts[:-1] or "handlers" in parts[:-1]:
        return "tasks"
    return None


def _plain_secret(key: Any, value: Any) -> bool:
    name = _text(key)
    text = _text(value)
    return bool(name) and value is not TAGGED and "{{" not in text and looks_secret(name, text)


def _tasks(doc: Any) -> Iterator[dict[Any, Any]]:
    """Tasks from a playbook or task list (also inside block/rescue/always), with a limit."""
    queue: list[Any] = [doc]
    count = 0
    while queue and count < MAX_NODES:
        node = queue.pop()
        count += 1
        if isinstance(node, list):
            queue.extend(node[:MAX_DOCS])
        elif isinstance(node, dict):
            if "hosts" in node:
                for key in ("tasks", "pre_tasks", "post_tasks", "handlers"):
                    queue.append(node.get(key))
                continue
            nested = [node.get(k) for k in ("block", "rescue", "always") if k in node]
            if nested:
                queue.extend(nested)
            yield node


_TASK_META = frozenset({"name", "when", "vars", "no_log", "tags", "register", "loop", "with_items"})
_COMMAND_MODULES = frozenset({"command", "shell", "raw", "script", "win_command", "win_shell"})


def _task_args(task: dict[Any, Any]) -> Iterator[tuple[Any, Any]]:
    """Task module arguments – both a dict and the free form `module: name=app password=…`."""
    for key, value in task.items():
        if _text(key) in _TASK_META:
            continue
        if isinstance(value, str) and "=" in value:
            if _text(key).rsplit(".", 1)[-1] in _COMMAND_MODULES:
                continue  # free text is a command line, not module arguments
            yield from key_values(value).items()
        else:
            yield from _dict(value).items()


def _task_has_password(task: dict[Any, Any]) -> bool:
    return any(
        _PASSWORD_PARAMS.match(_text(arg_key)) and arg_value not in (None, "")
        for arg_key, arg_value in _task_args(task)
    )


def _task_plain_secret(task: dict[Any, Any]) -> bool:
    """Password written directly in a task argument (not `{{ variable }}` or `!vault`)."""
    return any(_plain_secret(k, v) for k, v in _task_args(task))


def ansible_hits(kind: str, docs: list[Any]) -> dict[str, int]:
    hits: dict[str, int] = {}
    for doc in docs:
        if kind == "vars":
            if any(_plain_secret(k, v) for k, v, _d in walk(doc)):
                hits["plain-secret"] = hits.get("plain-secret", 0) + 1
            continue
        for play in _list(doc) if kind == "playbook" else []:
            if isinstance(play, dict) and any(
                _plain_secret(k, v) for k, v, _d in walk(play.get("vars"))
            ):
                hits["plain-secret"] = hits.get("plain-secret", 0) + 1
        for task in _tasks(doc):
            if _task_plain_secret(task):
                hits["plain-secret"] = hits.get("plain-secret", 0) + 1
            if task.get("no_log") is not True and _task_has_password(task):
                hits["no-log"] = hits.get("no-log", 0) + 1
    return hits


def ini_inventory_hits(text: str) -> int:
    """INI inventory lines (`hosts.ini`) with a plain-text password (`ansible_ssh_pass=…`)."""
    count = 0
    for line in text.splitlines()[:MAX_NODES]:
        stripped = line.strip()
        if not stripped or stripped.startswith(("#", ";", "[")):
            continue
        if any("{{" not in v and looks_secret(k, v) for k, v in key_values(stripped).items()):
            count += 1
    return count


# --------------------------------------------------------------------------- check


@register
class IacRisks(Check):
    id = "iac-risks"
    title = "Risky infrastructure settings (Kubernetes, Terraform, Ansible)"
    severity = Severity.MEDIUM
    category = Category.SECURITY

    def run(self, repo: RepoContext) -> list[Finding]:
        findings: list[Finding] = []
        unparsable: list[str] = []
        for path in _yaml_files(repo):
            if path.startswith((".github/", ".gitea/", ".forgejo/", ".gitlab")):
                continue  # CI workflows are handled by ci-security
            text = repo.read_text(path)
            if text is None or "\0" in text:
                continue
            if "{{" in text and "templates/" in path:
                findings.extend(self._helm(path, text))
                continue
            try:
                docs = _load_all(text, strict=True)
            except _BadYaml:
                # only files the check would otherwise go through: a manifest or Ansible playbook;
                # other invalid YAML (and templates with {{ }}) would be just noise
                if (
                    "{{" not in text
                    and "{%" not in text
                    and (
                        (_K8S_API.search(text) and _K8S_KIND.search(text))
                        or _ansible_kind(path, [])
                    )
                ):
                    unparsable.append(path)
                docs = _load_all(text)
            findings.extend(self._k8s(path, docs))
            kind = _ansible_kind(path, docs)
            if kind:
                for rule, count in sorted(ansible_hits(kind, docs).items()):
                    findings.append(self._emit(ANSIBLE_RULES, "ansible", rule, path, count=count))
        for path in [f for f in repo.tracked_files if _ini_inventory(f)][:MAX_FILES]:
            text = repo.read_text(path)
            if text and "\0" not in text and (count := ini_inventory_hits(text)):
                findings.append(
                    self._emit(ANSIBLE_RULES, "ansible", "plain-secret", path, count=count)
                )
        for path in [f for f in repo.tracked_files if f.endswith(".tf")][:MAX_FILES]:
            if _is_vendored(path) or "/.terraform/" in f"/{path}":
                continue
            text = repo.read_text(path)
            if text is None:
                continue
            for rule, places in sorted(terraform_hits(text).items()):
                names = sorted({name for _line, name in places})
                findings.append(
                    self._emit(
                        TF_RULES,
                        "terraform",
                        rule,
                        path,
                        line=min(line for line, _name in places),
                        names=names,
                        count=len(places),
                    )
                )
        findings = findings[:MAX_FINDINGS]
        if unparsable:
            findings.append(self.unparsable(unparsable))
        return findings

    def _emit(
        self,
        rules: dict[str, Rule],
        prefix: str,
        rule: str,
        path: str,
        *,
        line: int | None = None,
        names: list[str] | None = None,
        count: int = 1,
    ) -> Finding:
        severity, text = rules[rule]
        message = text
        if names:
            shown = ", ".join(n[:60] for n in names[:3]) + (" …" if len(names) > 3 else "")
            message = f"{shown}: {message}"
        return self.finding(
            message,
            severity=severity,
            path=path,
            line=line,
            key=f"{prefix}:{rule}:{path}",
            kind=rule,
            count=count,
        )

    def _k8s(self, path: str, docs: list[Any]) -> list[Finding]:
        merged: dict[str, set[str]] = {}
        for doc in docs:
            for rule, names in k8s_hits(doc).items():
                merged.setdefault(rule, set()).update(names)
        return [
            self._emit(K8S_RULES, "k8s", rule, path, names=sorted(names), count=len(names))
            for rule, names in sorted(merged.items())
        ]

    def _helm(self, path: str, text: str) -> list[Finding]:
        if not re.search(r"(?m)^kind:", text):
            return []
        return [
            self._emit(K8S_RULES, "k8s", rule, path, line=line)
            for rule, line in sorted(helm_hits(text).items())
        ]
