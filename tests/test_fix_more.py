"""More automatic fixes and the `repo-doctor fix` command (#196)."""

from __future__ import annotations

from datetime import date
from pathlib import Path

import pytest
import yaml

from repo_doctor import cli, fixes
from repo_doctor.checks.base import get_check
from repo_doctor.checks.docker import add_user
from repo_doctor.checks.quality import SOURCE_MIN
from repo_doctor.checks.static_code import bind_db_ports
from repo_doctor.eol import suggested_runtime
from repo_doctor.gitwrap import Git
from repo_doctor.models import Patch
from tests.factory import RepoBuilder
from tests.helpers import ctx, run

TODAY = date(2026, 9, 30)


def _patch(check_id: str, path: Path) -> Patch:
    check = get_check(check_id)
    assert check is not None
    findings = [f for f in run(check_id, path) if f.fixable]
    assert findings, check_id
    (patch,) = check.fixes(ctx(path), findings)
    return patch


def _apply(rb: RepoBuilder, patch: Patch) -> str:
    result = fixes.apply(Git(rb.path), [patch], today=TODAY)
    assert result.branch is not None
    return result.branch


def _show(rb: RepoBuilder, branch: str, path: str) -> str:
    raw = Git(rb.path).show_file(branch, path)
    assert raw is not None
    return raw.decode()


def _clean(rb: RepoBuilder) -> None:
    """Neither the working tree nor the index changed (fixes go only into a new branch)."""
    assert rb.git("status", "--porcelain").strip() == ""


def _sources(rb: RepoBuilder, ext: str) -> RepoBuilder:
    for i in range(SOURCE_MIN):
        rb.write(f"src/m{i}.{ext}", "x = 1\n")
    return rb


def test_committed_artifacts_untracked_and_ignored(tmp_path: Path) -> None:
    rb = RepoBuilder.create(tmp_path / "r")
    rb.write("app.py", "x = 1\n").write("pkg/__pycache__/app.cpython-312.pyc", "x")
    for i in range(30):
        rb.write(f"web/node_modules/lib{i}/index.js", "module.exports = 1\n")
    rb.write(".DS_Store", "x").commit()
    patch = _patch("committed-artifacts", rb.path)
    diff = fixes.render_diff(patch)
    assert (
        "more files will no longer be tracked" in diff
    )  # a long list is only counted in the preview
    branch = _apply(rb, patch)
    files = rb.git("ls-tree", "-r", "--name-only", branch).split()
    assert "app.py" in files and not any("node_modules" in f or f.endswith(".pyc") for f in files)
    assert ".DS_Store" not in files
    ignore = _show(rb, branch, ".gitignore")
    assert "node_modules/" in ignore and "__pycache__/" in ignore and ".DS_Store" in ignore
    assert (rb.path / "web/node_modules/lib0/index.js").exists()  # the files stayed on disk
    _clean(rb)


def test_committed_artifacts_keeps_equivalent_ignore_rule(tmp_path: Path) -> None:
    rb = RepoBuilder.create(tmp_path / "r")
    rb.write(".gitignore", "node_modules\n").write("node_modules/x/index.js", "1\n")
    rb.git("add", "-f", ".")
    rb.commit()
    patch = _patch("committed-artifacts", rb.path)
    assert [c.path for c in patch.changes] == ["node_modules/x/index.js"]  # .gitignore unchanged


def test_line_endings_normalized_with_gitattributes(tmp_path: Path) -> None:
    rb = RepoBuilder.create(tmp_path / "r")
    rb.write("a.py", "x = 1\n").write("b.py", b"y = 2\r\nz = 3\r\n").write("c.txt", b"m\r\nn\n")
    rb.write("run.bat", b"@echo off\r\n").write("bin.dat", b"\x00\xfe\r\n").commit()
    patch = _patch("line-endings", rb.path)
    branch = _apply(rb, patch)
    attrs = _show(rb, branch, ".gitattributes")
    assert "* text=auto" in attrs and "*.bat text eol=crlf" in attrs
    assert "\r" not in _show(rb, branch, "b.py") and "\r" not in _show(rb, branch, "c.txt")
    # native CRLF: LF in git, CRLF on disk according to `eol=crlf` (#259)
    assert _show(rb, branch, "run.bat") == "@echo off\n"
    raw = Git(rb.path).show_file(branch, "bin.dat")
    assert raw is not None and b"\r" in raw  # a binary file is not converted


def test_bind_db_ports() -> None:
    text = (
        "services:\n  db:\n    image: postgres:16\n    ports:\n"
        '      - "5432:5432"\n      - 0.0.0.0:6379:6379/tcp  # cache\n      - "8080:80"\n'
    )
    out = bind_db_ports(text)
    assert '- "127.0.0.1:5432:5432"' in out
    assert '- "127.0.0.1:6379:6379/tcp"  # cache' in out
    assert '- "8080:80"' in out  # the app is unchanged


def test_compose_db_port_fix(tmp_path: Path) -> None:
    rb = RepoBuilder.create(tmp_path / "r")
    rb.write(
        "compose.yaml",
        'services:\n  db:\n    image: postgres:16.4\n    ports:\n      - "5432:5432"\n',
    ).commit()
    patch = _patch("compose-risks", rb.path)
    branch = _apply(rb, patch)
    doc = yaml.safe_load(_show(rb, branch, "compose.yaml"))
    assert doc["services"]["db"]["ports"] == ["127.0.0.1:5432:5432"]


def test_compose_long_syntax_gives_reason(tmp_path: Path) -> None:
    rb = RepoBuilder.create(tmp_path / "r")
    rb.write(
        "compose.yaml",
        "services:\n  db:\n    image: postgres:16.4\n    ports:\n"
        "      - target: 5432\n        published: 5432\n",
    ).commit()
    # the fix cannot be made → the finding is not marked fixable (#259), the reason is in the
    # fix preview of another service and in the check description
    (found,) = run("compose-risks", rb.path)
    assert not found.fixable
    check = get_check("compose-risks")
    assert check is not None
    (patch,) = check.fixes(ctx(rb.path), [found])
    assert not patch.changes and "host_ip" in patch.notes[0]


def test_add_user() -> None:
    text = (
        'FROM python:3.12 AS build\nCMD x\nFROM python:3.12-slim\nRUN a \\\n  CMD no\nCMD ["app"]\n'
    )
    out = add_user(text)
    assert out.endswith('USER 65534:65534\nCMD ["app"]\n')
    assert out.count("USER") == 1
    assert add_user("FROM alpine\nRUN x") == "FROM alpine\nRUN x\nUSER 65534:65534\n"


def test_docker_user_and_dockerignore_in_one_patch(tmp_path: Path) -> None:
    rb = RepoBuilder.create(tmp_path / "r")
    rb.write("Dockerfile", 'FROM python:3.12.5-slim\nCOPY . /app\nCMD ["python", "/app/a.py"]\n')
    rb.write("a.py", "print(1)\n").commit()
    patch = _patch("docker-hygiene", rb.path)
    branch = _apply(rb, patch)
    assert "USER 65534:65534\nCMD" in _show(rb, branch, "Dockerfile")
    assert ".git" in _show(rb, branch, ".dockerignore")


def test_dependency_bot_dependabot_on_github(tmp_path: Path) -> None:
    rb = RepoBuilder.create(tmp_path / "r")
    rb.write("pyproject.toml", "[project]\nname='x'\n").write("uv.lock", "version = 1\n")
    rb.write("web/package.json", "{}").write(".github/workflows/ci.yml", "on: push\n").commit()
    rb.remote("origin", "git@github.com:someone/proj.git")
    patch = _patch("dependency-bot-missing", rb.path)
    branch = _apply(rb, patch)
    doc = yaml.safe_load(_show(rb, branch, ".github/dependabot.yml"))
    pairs = {(u["package-ecosystem"], u["directory"]) for u in doc["updates"]}
    assert pairs == {("uv", "/"), ("npm", "/web"), ("github-actions", "/")}


def test_dependabot_yaml_escapes_directory_names() -> None:
    from repo_doctor.checks.quality import dependabot_yaml

    evil = 'a" \n  - package-ecosystem: "npm'
    text = dependabot_yaml(['x"y #z/package.json', f"{evil}/go.mod", "bad\x01/Cargo.toml"])
    doc = yaml.safe_load(text)
    assert doc["updates"] == [
        {"package-ecosystem": "npm", "directory": '/x"y #z', "schedule": {"interval": "weekly"}}
    ]


def test_dependency_bot_renovate_elsewhere(tmp_path: Path) -> None:
    rb = RepoBuilder.create(tmp_path / "r")
    rb.write("go.mod", "module x\n").commit()
    rb.remote("origin", "https://git.example.ts.net/someone/proj.git")
    patch = _patch("dependency-bot-missing", rb.path)
    assert patch.changes[0].path == "renovate.json"


def test_lint_config_templates(tmp_path: Path) -> None:
    rb = RepoBuilder.create(tmp_path / "r")
    _sources(rb, "py").write("pyproject.toml", "[project]\nname='x'\n")
    _sources(rb, "js").write("package.json", "{}").commit()
    patch = _patch("lint-config-missing", rb.path)
    assert {c.path for c in patch.changes} == {"ruff.toml", "biome.json"}
    branch = _apply(rb, patch)
    assert run("lint-config-missing", rb.path) != []  # the working tree did not change
    rb.git("checkout", "-q", branch)
    assert run("lint-config-missing", rb.path) == []


def test_runtime_pin_from_dockerfile_or_suggested(tmp_path: Path) -> None:
    assert suggested_runtime("python", date(2026, 12, 15)) == "3.14"
    assert suggested_runtime("node", date(2026, 12, 15)) == "26"
    assert suggested_runtime("node", date(2026, 6, 1)) == "24"
    rb = RepoBuilder.create(tmp_path / "r")
    _sources(rb, "py").write("requirements.txt", "flask\n")
    rb.write("Dockerfile", "FROM python:3.12-slim\n").commit()
    patch = _patch("runtime-unpinned", rb.path)
    assert patch.changes[0].path == ".python-version" and patch.changes[0].content == "3.12\n"


def test_eol_runtime_is_not_fixable(tmp_path: Path) -> None:
    rb = RepoBuilder.create(tmp_path / "r")
    rb.write("app.py", "x = 1\n").write(".python-version", "3.8\n").commit()
    (f,) = run("runtime-unpinned", rb.path)
    assert f.key.startswith("python-eol") and not f.fixable


def test_cli_fix_preview_then_apply(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    rb = RepoBuilder.create(tmp_path / "r")
    rb.write("app.py", "x = 1\n").commit()
    assert cli.main(["fix", str(rb.path), "--only", "license-missing"]) == 0
    out = capsys.readouterr().out
    assert "license-missing" in out and "+++ b/LICENSE" in out and "--apply" in out
    assert "readme-missing" not in out
    assert rb.git("branch", "--list", "repo-doctor/*").strip() == ""
    assert cli.main(["fix", str(rb.path), "--only", "license-missing", "--apply"]) == 0
    out = capsys.readouterr().out
    assert "Created branch repo-doctor/fixes-" in out
    assert rb.git("branch", "--list", "repo-doctor/*").strip() != ""
    _clean(rb)


def test_cli_fix_nothing_to_fix(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    rb = RepoBuilder.create(tmp_path / "r")
    rb.write("app.py", "x = 1\n").commit()
    assert cli.main(["fix", str(rb.path), "--only", "conflict-markers"]) == 1
    assert "No automatic fix" in capsys.readouterr().out
    assert cli.main(["fix", str(tmp_path)]) == 2  # not a repo
