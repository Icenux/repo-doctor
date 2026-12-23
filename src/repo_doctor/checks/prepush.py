"""Missing protection against pushing secrets (`prepush-guard`)."""

from __future__ import annotations

import os
from pathlib import Path
from typing import Any

import yaml

from repo_doctor.checks.base import Check, RepoContext, register
from repo_doctor.guard import HOOK_MARKER, HOOK_SCRIPT
from repo_doctor.models import (
    Category,
    FileChange,
    Finding,
    LocalAction,
    Patch,
    Severity,
    last_top_level_key,
)

SECRET_TOOLS = ("gitleaks", "repo-doctor", "detect-secrets", "trufflehog", "ggshield", "secretlint")
PRECOMMIT_BLOCK = """\
  - repo: local
    hooks:
      - id: repo-doctor-guard
        name: repo-doctor guard ({name})
        entry: repo-doctor guard
        language: system
        pass_filenames: false
        always_run: true
        stages: [pre-push]
"""


def _precommit_block() -> str:
    return PRECOMMIT_BLOCK.format(name="secrets before push")


def precommit_protects(text: str) -> bool:
    """Does `.pre-commit-config.yaml` have a secret scanner that also runs on `pre-push`?"""
    try:
        data: Any = yaml.safe_load(text)
    except yaml.YAMLError:
        return False
    if not isinstance(data, dict):
        return False
    default_stages = data.get("default_stages") or []
    for repo in data.get("repos") or []:
        if not isinstance(repo, dict):
            continue
        source = str(repo.get("repo", ""))
        for hook in repo.get("hooks") or []:
            if not isinstance(hook, dict):
                continue
            ident = " ".join(str(hook.get(k, "")) for k in ("id", "entry", "name")) + " " + source
            if not any(tool in ident for tool in SECRET_TOOLS):
                continue
            stages = hook.get("stages") or default_stages
            if any(s in ("pre-push", "push") for s in stages):
                return True
    return False


def _read_hook(path: Path) -> str:
    """Start of the hook. A symlink or anything other than a regular file is not read (a foreign
    .git could plant one, e.g. to /dev/zero) – returns "", so it is treated as a foreign hook."""
    try:
        if path.is_symlink() or not path.is_file():
            return ""
        with path.open("rb") as fh:
            return fh.read(65536).decode("utf-8", "replace")
    except OSError:
        return ""


def _hook_ok(path: Path) -> bool:
    return path.is_file() and os.access(path, os.X_OK)


@register
class PrepushGuard(Check):
    id = "prepush-guard"
    local_only = True
    title = "No protection against pushing secrets"
    severity = Severity.LOW
    category = Category.SECURITY
    fixable = True

    def run(self, repo: RepoContext) -> list[Finding]:
        if not repo.git.remotes():
            return []  # without a remote there is nowhere to push
        hooks_path = repo.git.user_hooks_path()
        hook_dir = (
            (repo.path / os.path.expanduser(hooks_path)) if hooks_path else repo.git.hooks_dir()
        )
        if _hook_ok(hook_dir / "pre-push"):
            return []
        for name in (".pre-commit-config.yaml", ".pre-commit-config.yml"):
            if name in repo.all_files:
                text = repo.read_text(name) or ""
                if precommit_protects(text):
                    return []
        # "fixable" only when the fix really offers at least one variant (#201)
        offered = any(pt.changes or pt.local for pt in self.fixes(repo, []))
        return [
            self.finding(
                "the repo has no pre-push hook that would stop a push containing a secret (nor gitleaks / repo-doctor guard in pre-commit for the pre-push stage)",
                key="prepush",
                fixable=offered,
            )
        ]

    def fixes(self, repo: RepoContext, findings: list[Finding]) -> list[Patch]:
        patches: list[Patch] = []
        name = next(
            (
                n
                for n in (".pre-commit-config.yaml", ".pre-commit-config.yml")
                if n in repo.all_files
            ),
            None,
        )
        text = repo.read_text(name) if name else None
        new: str | None = None
        if text is None and name is None:
            new = "repos:\n" + _precommit_block()
            # if precommit-missing creates the file in the same fix, the block is appended to it (#192)
            change = FileChange(
                path=".pre-commit-config.yaml",
                action="create",
                content=new,
                extend=_precommit_block(),
                extend_after_key="repos",
            )
        elif text is not None and _repos_is_last_top_level(text):
            new = text + ("" if text.endswith("\n") else "\n") + _precommit_block()
            change = FileChange(path=str(name), action="replace", content=new, old=text)
        reasons: list[str] = []
        if new is None:
            reasons.append(
                f"{name}: repos is not the last key of the file – add the hook block by hand (repo-doctor explain prepush-guard)"
            )
        if new is not None:
            patches.append(
                Patch(
                    check_id=self.id,
                    variant="precommit",
                    title="in the repo via pre-commit",
                    summary="repo-doctor guard hook for the pre-push stage in .pre-commit-config.yaml (shared with others, commit to the fixes branch)",
                    changes=[change],
                    notes=[
                        "Everyone activates it with: pre-commit install --hook-type pre-push (the hook needs repo-doctor in PATH).",
                    ],
                )
            )
        hook = repo.git.hooks_dir() / "pre-push"
        if repo.git.user_hooks_path():
            reasons.append("core.hooksPath is set – no local hook is installed into .git/hooks")
        elif (hook.exists() or hook.is_symlink()) and HOOK_MARKER not in _read_hook(hook):
            # apply would not overwrite a custom hook and would fail (#201)
            reasons.append(
                "{hook} already exists (your own hook) – add this to it by hand: repo-doctor guard".format(
                    hook=".git/hooks/pre-push"
                )
            )
        else:
            patches.append(
                Patch(
                    check_id=self.id,
                    variant="local",
                    title="local only (.git/hooks)",
                    summary="installs .git/hooks/pre-push, which runs repo-doctor guard (your clone only, nothing is committed)",
                    local=[
                        LocalAction(
                            kind="hook",
                            key="pre-push",
                            value=HOOK_SCRIPT,
                            description="hook .git/hooks/pre-push → repo-doctor guard",
                        )
                    ],
                    notes=["One-off bypass: git push --no-verify. To uninstall, delete the hook."],
                )
            )
        if not patches:
            # without a variant just a carrier of reasons; the fix shows them at the finding (#201)
            patches.append(
                Patch(check_id=self.id, title="pre-push hook", summary="", notes=reasons)
            )
        return patches


def _repos_is_last_top_level(text: str) -> bool:
    """Can the block be safely appended at the end? (`repos:` is the last top-level key)."""
    return last_top_level_key(text) == "repos"
