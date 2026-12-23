"""Pseudo-checks that do not produce findings themselves (they exist for the docs and `explain`)."""

from __future__ import annotations

import shlex

from repo_doctor.checks.base import INCOMPLETE_ID, UNSAFE_OWNERSHIP_ID, Check, RepoContext, register
from repo_doctor.models import Category, Finding, Severity


@register
class ScanIncomplete(Check):
    id = INCOMPLETE_ID
    title = "Incomplete scan"
    severity = Severity.LOW
    category = Category.MAINTENANCE

    def run(self, repo: RepoContext) -> list[Finding]:
        return []


@register
class UnsafeOwnership(Check):
    """The finding is created by the scanner when git refuses the repo because of `safe.directory`."""

    id = UNSAFE_OWNERSHIP_ID
    title = "Untrusted owner"
    severity = Severity.LOW
    category = Category.GIT

    def run(self, repo: RepoContext) -> list[Finding]:
        return []

    def for_path(self, path: str) -> Finding:
        return self.finding(
            f"Git refused the repo because it belongs to another user (safe.directory). If you trust it, allow it: git config --global --add safe.directory {shlex.quote(path)} – repo-doctor never does this on its own. Until then the repo cannot be checked.",
            key="safe.directory",
        )
