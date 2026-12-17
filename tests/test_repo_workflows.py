"""Workflow repozitáře nemají v sobě jména účtů (#277): přiřazení PR jde přes proměnnou repozitáře."""

from __future__ import annotations

import re
from pathlib import Path

ROOT = Path(__file__).parent.parent
WORKFLOWS = sorted((ROOT / ".github" / "workflows").glob("*.yml"))
# `--assignee` / `--reviewer` smí dostat jen proměnnou prostředí nebo pole, nikdy jméno napsané přímo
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
    # prázdná proměnná = bez přiřazení (gh by jinak dostal `--assignee ""` a selhal)
    assert 'if [ -n "$ASSIGNEE" ]; then assignee=(--assignee "$ASSIGNEE"); fi' in text
    assert '"${assignee[@]}"' in text
    assert "set -x" not in text  # hodnota se nevypisuje do logu
