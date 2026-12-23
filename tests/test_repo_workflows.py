"""The repository workflows contain no account names (#277): PR assignment goes through a repository variable."""

from __future__ import annotations

import re
from pathlib import Path

ROOT = Path(__file__).parent.parent
WORKFLOWS = sorted((ROOT / ".github" / "workflows").glob("*.yml"))
# `--assignee` / `--reviewer` may only get an environment variable or an array, never a hard-coded name
LITERAL_ACCOUNT = re.compile(r"--(assignee|reviewer|add-assignee|add-reviewer)[ =](?![\"']?\$)")


def test_workflows_name_no_account() -> None:
    assert WORKFLOWS
    offenders = [
        f"{f.name}:{n}: {line.strip()}"
        for f in WORKFLOWS
        for n, line in enumerate(f.read_text(encoding="utf-8").splitlines(), start=1)
        if LITERAL_ACCOUNT.search(line)
    ]
    assert offenders == []


def test_dependency_pr_assignee_comes_from_repository_variable() -> None:
    text = (ROOT / ".github" / "workflows" / "dependency-updates.yml").read_text(encoding="utf-8")
    assert "ASSIGNEE: ${{ vars.PR_ASSIGNEE }}" in text
    # empty variable = no assignment (gh would otherwise get `--assignee ""` and fail)
    assert 'if [ -n "$ASSIGNEE" ]; then assignee=(--assignee "$ASSIGNEE"); fi' in text
    assert '"${assignee[@]}"' in text
    assert "set -x" not in text  # the value is not printed to the log
