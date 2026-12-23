"""Treatment templates and scoring of a clean repo (#197)."""

from __future__ import annotations

import re
from pathlib import Path

from repo_doctor import templates
from repo_doctor.checks.base import get_check
from repo_doctor.checks.static_code import _scan_js
from repo_doctor.ecosystem import Ecosystem
from repo_doctor.fixes import plan
from repo_doctor.models import Category, Finding, Severity
from repo_doctor.scoring import score
from tests.factory import RepoBuilder
from tests.helpers import ctx
from tests.test_fixes import _findings


def test_readme_install_follows_package_manager() -> None:
    assert "pip install -r requirements.txt" in templates.install_command(
        Ecosystem.PYTHON, {"requirements.txt", "main.py"}
    )
    assert "uv sync" in templates.install_command(Ecosystem.PYTHON, {"pyproject.toml", "uv.lock"})
    assert "poetry install" in templates.install_command(Ecosystem.PYTHON, {"poetry.lock"})
    assert "pnpm install" in templates.install_command(Ecosystem.NODE, {"pnpm-lock.yaml"})
    assert templates.install_command(None, set()) == "TODO"


def test_readme_fix_without_uv(tmp_path: Path) -> None:
    rb = RepoBuilder.create(tmp_path / "r")
    rb.write("requirements.txt", "requests==2.32.3\n").write("main.py", "print(1)\n").commit()
    (patch,) = [p for p in plan(ctx(rb.path), _findings(rb.path)) if p.check_id == "readme-missing"]
    content = patch.changes[0].content or ""
    assert "uv sync" not in content and "pip install -r requirements.txt" in content


_SHA = re.compile(r"^[0-9a-f]{40}$")


def test_templates_pin_actions_and_hooks_to_sha() -> None:
    """ci-security flags actions pinned to a tag – our own templates must lead by example."""
    texts = [templates.PRECOMMIT_BASE, templates.PRECOMMIT_PYTHON, templates.PRECOMMIT_NODE]
    texts += list(templates.CI.values())
    pins = 0
    for text in texts:
        for m in re.finditer(r"(?:uses:\s*[\w.-]+/[\w.-]+@|rev:\s*)(\S+)(.*)", text):
            ref, rest = m.group(1), m.group(2)
            assert _SHA.match(ref), f"not pinned: {m.group(0)}"
            assert "#" in rest, f"missing version comment: {m.group(0)}"
            pins += 1
    assert pins >= 10


def test_generated_ci_has_no_unpinned_actions(tmp_path: Path) -> None:
    rb = RepoBuilder.create(tmp_path / "r")
    rb.write(".github/workflows/ci.yml", templates.CI["python"]).commit()
    check = get_check("ci-security")
    assert check is not None
    unpinned = [f for f in check.run(ctx(rb.path)) if f.kind == "unpinned"]
    assert unpinned == []


def _f(check_id: str, sev: Severity, n: int = 1) -> list[Finding]:
    return [
        Finding(
            check_id=check_id,
            severity=sev,
            category=Category.MAINTENANCE,
            title=check_id,
            message=f"{check_id} {i}",
        )
        for i in range(n)
    ]


def test_score_separates_secret_from_many_small_issues() -> None:
    minor = [x for i in range(9) for x in _f(f"m{i}", Severity.MEDIUM)] + [
        x for i in range(11) for x in _f(f"l{i}", Severity.LOW)
    ]
    secret = _f("secrets-tree", Severity.HIGH)
    assert score(minor) >= 40  # minor issues do not push a repo below 40
    assert score(secret) <= 39  # one secret is always worse than minor issues
    assert score(minor) > score(secret) > score(secret + minor) >= 1


def test_small_clean_repo_scores_high(tmp_path: Path) -> None:
    rb = RepoBuilder.create(tmp_path / "r")
    rb.write("README.md", "# r\n").write(".gitignore", "__pycache__/\n.venv/\n")
    rb.write("main.py", "print(1)\n").write("tests/test_main.py", "def test(): pass\n")
    rb.write("requirements.txt", "requests==2.32.3\n").commit()
    c = ctx(rb.path)
    no_remote = get_check("no-remote")
    incomplete = get_check("gitignore-incomplete")
    assert no_remote is not None and incomplete is not None
    (nr,) = no_remote.run(c)
    (gi,) = incomplete.run(c)
    assert nr.severity == Severity.LOW  # one commit, nothing much to lose
    assert gi.severity == Severity.LOW  # .env is not in the repo, this is prevention
    missing = gi.data["missing"]
    assert (
        isinstance(missing, list) and "dist/" not in missing
    )  # a script without a package has no dist/
    assert score([nr, gi]) >= 90


def test_gitignore_incomplete_is_medium_with_real_env_file(tmp_path: Path) -> None:
    rb = RepoBuilder.create(tmp_path / "r")
    rb.write(".gitignore", "__pycache__/\n").write("main.py", "print(1)\n").commit()
    (rb.path / ".env").write_text("A=1\n")
    incomplete = get_check("gitignore-incomplete")
    assert incomplete is not None
    (gi,) = incomplete.run(ctx(rb.path))
    assert gi.severity == Severity.MEDIUM


def test_js_exec_with_concatenated_string() -> None:
    hits = _scan_js("a.js", 'const cp = require("child_process");\ncp.exec("ls " + dir);\n')
    assert hits.get("exec-concat") == [2]
    assert "exec-concat" not in _scan_js("b.js", 'cp.exec("ls -la");\nre.exec(s);\n')
