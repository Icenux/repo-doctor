"""Secret scan in large repos (#285): gitleaks scope in the working tree and a shared time limit."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from repo_doctor import secrets_scan
from repo_doctor.checks import secrets as secrets_check
from repo_doctor.config import Config, LimitsConfig
from tests import factory as fx
from tests.factory import RepoBuilder
from tests.helpers import run


def _big_repo(tmp_path: Path) -> RepoBuilder:
    """A repo with a tracked and an untracked file and large ignored folders."""
    rb = RepoBuilder.create(tmp_path / "r")
    rb.write(".gitignore", "node_modules/\nbuild/\n.gradle/\n*.log\n")
    rb.write("src/app.py", f'TOKEN = "{fx.fake_github_token(51)}"\n')
    rb.commit()
    rb.write("notes.txt", "untracked, not ignored\n")
    for i in range(200):
        rb.write(f"node_modules/pkg{i}/index.js", f'k = "{fx.fake_github_token(100 + i)}"\n')
    rb.write("build/out.txt", f"key = {fx.fake_aws_key(7)}\n")
    rb.write(".gradle/cache.bin", "x\n")
    rb.write("debug.log", f"key = {fx.fake_aws_key(8)}\n")
    return rb


def _fake_gitleaks(
    monkeypatch: pytest.MonkeyPatch,
    report: list[dict[str, Any]] | None = None,
    *,
    timeout: bool = False,
    on_run: Any = None,
) -> list[dict[str, Any]]:
    calls: list[dict[str, Any]] = []
    monkeypatch.setattr(secrets_scan, "gitleaks_available", lambda: True)
    monkeypatch.setattr("repo_doctor.checks.secrets.gitleaks_available", lambda: True)

    def fake_exec(cmd: list[str], limit: float, env: dict[str, str] | None = None) -> None:
        source = Path(cmd[cmd.index("--source") + 1])
        seen: dict[str, Path] = {}
        for base, _dirs, files in os.walk(source):
            for f in files:  # farm symlinks as files
                seen[str((Path(base) / f).relative_to(source))] = (Path(base) / f).resolve()
        calls.append(
            {"cmd": cmd, "limit": limit, "source": source, "files": sorted(seen), "targets": seen}
        )
        if on_run is not None:
            on_run(limit)
        if timeout:
            raise subprocess.TimeoutExpired(cmd, limit)
        out = Path(cmd[cmd.index("--report-path") + 1])
        out.write_text(json.dumps(report or []))

    monkeypatch.setattr(secrets_scan, "_exec", fake_exec)
    return calls


# -- secrets-tree: gitleaks gets only the built-in scanner's files -----------------------


def test_tree_gitleaks_is_not_given_ignored_folders(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    rb = _big_repo(tmp_path)
    calls = _fake_gitleaks(monkeypatch)
    run("secrets-tree", rb.path)
    (call,) = calls
    assert call["source"] != rb.path
    assert call["files"] == [".gitignore", "notes.txt", "src/app.py"]
    assert "--follow-symlinks" in call["cmd"] and "--no-git" in call["cmd"]
    # the symlinks point to the same files in the repo
    assert call["targets"]["src/app.py"] == (rb.path / "src" / "app.py").resolve()


def test_builtin_tree_scanner_has_the_same_scope(tmp_path: Path) -> None:
    rb = _big_repo(tmp_path)
    paths = {f.location.path for f in run("secrets-tree", rb.path) if f.check_id == "secrets-tree"}
    assert paths == {"src/app.py"}


def test_tree_findings_of_tracked_files_unchanged(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A gitleaks finding from a tracked file has the same path, line and fingerprint as before.

    gitleaks with `--follow-symlinks` reports `File` as the real path in the repo and `SymlinkFile`
    as the path in the farm; both are converted to the path in the repo."""
    rb = RepoBuilder.create(tmp_path / "r")
    token = fx.fake_github_token(61)
    rb.write("cfg/app.ini", f"x = 1\ntoken = {token}\n").commit()
    item = {"RuleID": "github-pat", "Secret": token, "Match": token, "StartLine": 2}
    calls: list[Path] = []

    def fake_exec(cmd: list[str], limit: float, env: dict[str, str] | None = None) -> None:
        source = Path(cmd[cmd.index("--source") + 1])
        calls.append(source)
        real = str((rb.path / "cfg/app.ini").resolve())
        entry = dict(item, File=real)
        if source != rb.path:
            entry["SymlinkFile"] = str(source / "cfg/app.ini")
        Path(cmd[cmd.index("--report-path") + 1]).write_text(json.dumps([entry]))

    monkeypatch.setattr(secrets_scan, "_exec", fake_exec)
    whole = secrets_scan.run_gitleaks(rb.path, history=False, timeout=5)
    farm = secrets_scan.run_gitleaks(rb.path, history=False, timeout=5, files=["cfg/app.ini"])
    assert calls[0] == rb.path and calls[1] != rb.path
    assert [(m.path, m.line, m.fingerprint, m.rule) for m in farm] == [
        (m.path, m.line, m.fingerprint, m.rule) for m in whole
    ]
    assert farm[0].path == "cfg/app.ini"


def test_link_farm_only_regular_files_inside_repo(tmp_path: Path) -> None:
    rb = RepoBuilder.create(tmp_path / "r")
    rb.write("a.txt", "a\n").write("dir/b.txt", "b\n")
    outside = tmp_path / "outside.txt"
    outside.write_text("secret\n")
    (rb.path / "link.txt").symlink_to(outside)
    (rb.path / ".gitleaks.toml").write_text("[extend]\nuseDefault = true\n")
    farm = tmp_path / "farm"
    farm.mkdir()
    linked = secrets_scan.link_farm(
        rb.path, farm, ["a.txt", "dir/b.txt", "link.txt", "../outside.txt", "/etc/hostname", "dir"]
    )
    # the repo's gitleaks config still applies, even when it is ignored
    assert linked == ["a.txt", "dir/b.txt", ".gitleaks.toml"]
    assert sorted(p.name for p in farm.rglob("*") if p.is_symlink()) == [
        ".gitleaks.toml",
        "a.txt",
        "b.txt",
    ]


def test_history_gitleaks_scans_repo_itself(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    rb = RepoBuilder.create(tmp_path / "r")
    rb.write("a.txt", "a\n").commit()
    calls = _fake_gitleaks(monkeypatch)
    secrets_scan.run_gitleaks(rb.path, history=True, timeout=5, files=["a.txt"])
    (call,) = calls
    assert call["source"] == rb.path and "--follow-symlinks" not in call["cmd"]


@pytest.mark.skipif(shutil.which("gitleaks") is None, reason="gitleaks is not installed")
def test_real_gitleaks_through_farm(
    tmp_path: Path,
) -> None:  # pragma: no cover - only with gitleaks
    rb = _big_repo(tmp_path)
    files = ["src/app.py", "notes.txt", ".gitignore"]
    found = secrets_scan.run_gitleaks(rb.path, history=False, timeout=60, files=files)
    whole = secrets_scan.run_gitleaks(rb.path, history=False, timeout=60)
    assert {m.path for m in found} == {"src/app.py"}
    tracked = [(m.path, m.line, m.fingerprint) for m in whole if m.path == "src/app.py"]
    assert [(m.path, m.line, m.fingerprint) for m in found] == tracked


# -- secrets-history: shared time limit, one finding per cause ---------------------------


class _Clock:
    def __init__(self) -> None:
        self.now = 1000.0

    def monotonic(self) -> float:
        return self.now


def _history_repo(tmp_path: Path) -> RepoBuilder:
    rb = RepoBuilder.create(tmp_path / "r")
    rb.write("a.py", f'TOKEN = "{fx.fake_github_token(71)}"\n').commit()
    return rb


def _incomplete(findings: list[Any]) -> list[Any]:
    return [f for f in findings if f.check_id == "scan-incomplete"]


def test_gitleaks_timeout_leaves_time_for_builtin_scanner(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """gitleaks uses up its whole share and times out; the built-in scanner then scans the history."""
    rb = _history_repo(tmp_path)
    clock = _Clock()
    monkeypatch.setattr(secrets_check, "time", SimpleNamespace(monotonic=clock.monotonic))

    def spend(limit: float) -> None:
        clock.now += limit

    calls = _fake_gitleaks(monkeypatch, timeout=True, on_run=spend)
    config = Config(limits=LimitsConfig(history_timeout_s=60))
    findings = run("secrets-history", rb.path, config)
    assert calls[0]["limit"] == 30
    assert [f.location.path for f in findings if f.check_id == "secrets-history"] == ["a.py"]
    (inc,) = _incomplete(findings)
    assert "gitleaks" in inc.message and "30 s" in inc.message
    assert inc.key == "secrets-history"


def test_both_scanners_timing_out_give_one_finding(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    rb = _history_repo(tmp_path)
    clock = _Clock()
    monkeypatch.setattr(secrets_check, "time", SimpleNamespace(monotonic=clock.monotonic))

    def spend_all(limit: float) -> None:
        clock.now += 60  # gitleaks "used up" the built-in scanner's time too

    _fake_gitleaks(monkeypatch, timeout=True, on_run=spend_all)
    findings = run("secrets-history", rb.path, Config(limits=LimitsConfig(history_timeout_s=60)))
    (inc,) = _incomplete(findings)
    assert "60 s" in inc.message and "gitleaks" in inc.message
    assert inc.key == "secrets-history"
    assert len({f.fingerprint("r") for f in findings}) == len(findings)


def test_builtin_timeout_alone_keeps_old_message(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from repo_doctor.gitwrap import Git, GitTimeout

    rb = _history_repo(tmp_path)

    def boom(self: Git, *a: str, timeout: float | None = None) -> Any:
        raise GitTimeout(a, 1)

    _fake_gitleaks(monkeypatch)
    monkeypatch.setattr(Git, "stream_lines", boom)
    findings = run("secrets-history", rb.path, Config(limits=LimitsConfig(history_timeout_s=8)))
    (inc,) = _incomplete(findings)
    assert inc.message == "secrets-history: the history was not fully scanned within 8 s"


def test_no_incomplete_when_both_finish(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    rb = _history_repo(tmp_path)
    _fake_gitleaks(monkeypatch)
    assert _incomplete(run("secrets-history", rb.path)) == []
