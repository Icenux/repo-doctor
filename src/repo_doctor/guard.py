"""`repo-doctor guard` – secret check of the commits that are about to be pushed.

It is run by the user's own `git push` through a `pre-push` hook (`.git/hooks/pre-push`
or pre-commit, stage `pre-push`). repo-doctor itself never runs hooks when it calls git
(`core.hooksPath=/dev/null`) – this is the opposite direction: the user calls it from a hook
in their repo. Only new commits are scanned (fast), the output is always masked.
"""

from __future__ import annotations

import contextlib
import os
import re
from collections.abc import Iterable
from dataclasses import dataclass, field
from pathlib import Path

from repo_doctor import words
from repo_doctor.config import Config, ConfigError, effective_for_repo, load_repo_overrides
from repo_doctor.gitwrap import Git, GitError
from repo_doctor.secrets_scan import SecretMatch, parse_log_patch

ZERO = re.compile(r"^0+$")
# treatment recognises its own hook by this (it does not overwrite foreign ones)
HOOK_MARKER = "# repo-doctor guard"
HOOK_SCRIPT = '#!/bin/sh\n# repo-doctor guard – secret check before a push (installed by repo-doctor)\n# Uninstall: delete this file. One-off bypass: git push --no-verify\nif command -v repo-doctor >/dev/null 2>&1; then\n    exec repo-doctor guard "$@"\nfi\necho "repo-doctor guard: repo-doctor is not in PATH – secret check skipped" >&2\nexit 0\n'


@dataclass
class GuardResult:
    matches: list[SecretMatch] = field(default_factory=list)
    ranges: list[str] = field(default_factory=list)
    allowlisted: int = 0
    errors: list[str] = field(
        default_factory=list
    )  # a range could not be walked → the push is stopped

    @property
    def blocked(self) -> bool:
        return bool(self.matches or self.errors)


def push_ranges(lines: Iterable[str], env: dict[str, str] | None = None) -> list[list[str]]:
    """Revision ranges from the pre-push hook (stdin `lref lsha rref rsha`) or from pre-commit."""
    env = dict(os.environ) if env is None else env
    out: list[list[str]] = []
    for line in lines:
        parts = line.split()
        if len(parts) != 4:
            continue
        _, local_sha, _, remote_sha = parts
        if ZERO.match(local_sha):
            continue  # branch deletion – nothing is sent
        if ZERO.match(remote_sha):
            out.append([local_sha, "--not", "--remotes"])
        else:
            out.append([f"{remote_sha}..{local_sha}"])
    if not out and env.get("PRE_COMMIT_TO_REF"):
        to_ref = env["PRE_COMMIT_TO_REF"]
        from_ref = env.get("PRE_COMMIT_FROM_REF", "")
        out.append(
            [f"{from_ref}..{to_ref}"]
            if from_ref and not ZERO.match(from_ref)
            else [to_ref, "--not", "--remotes"]
        )
    return out


def run_guard(
    repo: Path, lines: Iterable[str], config: Config, env: dict[str, str] | None = None
) -> GuardResult:
    from repo_doctor.checks.base import get_check
    from repo_doctor.checks.secrets import _to_finding

    git = Git(repo)
    with contextlib.suppress(
        ConfigError
    ):  # an invalid .repo-doctor.toml must not disable the check
        config = effective_for_repo(config, load_repo_overrides(repo))
    result = GuardResult()
    seen: set[tuple[str, str]] = set()
    for rng in push_ranges(lines, env):
        if len(rng) == 1 and ".." in rng[0]:
            base, _, tip = rng[0].partition("..")
            if base and not git.ok("cat-file", "-e", f"{base}^{{commit}}"):
                # the remote has a commit that is not available locally (force push, not fetched) → everything is new
                rng = [tip, "--not", "--remotes"]
        result.ranges.append(" ".join(rng))
        try:
            out = git.run(
                "log", "-p", "-U0", "--no-color", "--no-textconv", "--no-ext-diff",
                "--no-renames", "--format=%x00commit %H %ct", *rng, "--",
                timeout=120,
            )  # fmt: skip
        except GitError as err:
            result.errors.append(f"{' '.join(rng)}: {err.stderr.strip()[:200] or err}")
            continue
        for m in parse_log_patch(out.splitlines()):
            if (m.fingerprint, m.path) in seen:
                continue
            seen.add((m.fingerprint, m.path))
            result.matches.append(m)
    checks = [c for c in (get_check("secrets-history"), get_check("secrets-tree")) if c]
    allowed = {a.hash for a in config.allowlist}
    if checks and allowed:
        kept = [
            m for m in result.matches
            if not any(
                _to_finding(c, m, history=c.id == "secrets-history").fingerprint(repo.name)
                in allowed
                for c in checks
            )
        ]  # fmt: skip
        result.allowlisted = len(result.matches) - len(kept)
        result.matches = kept
    return result


def render(result: GuardResult) -> str:
    if result.errors and not result.matches:
        return "\n".join(
            [
                "repo-doctor guard: push stopped – the new commits could not be checked:",
                *(f"  ! {e}" for e in result.errors[:5]),
                "",
                "Try git fetch and push again. As a last resort the check can be bypassed: git push --no-verify",
            ]
        )
    lines = ["repo-doctor guard: push stopped – the new commits contain secrets:"]
    for m in result.matches[:20]:
        commit = (m.commit or "")[:8]
        lines.append(f"  ▲ {m.kind}: {m.masked} · {m.path}:{m.line} · commit {commit}")
    if len(result.matches) > 20:
        lines.append(f"  {words.more(len(result.matches) - 20)}")
    lines += [
        "",
        "What next:",
        "  1. Remove the secret from the commit (git commit --amend / git rebase -i) and revoke it",
        "     with the provider – even an unpushed one may have leaked elsewhere.",
        "  2. False positive? Add it to the allowlist (repo-doctor TUI, repo card, key a).",
        "  3. As a last resort the check can be bypassed: git push --no-verify",
    ]
    return "\n".join(lines)
