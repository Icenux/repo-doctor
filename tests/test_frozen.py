"""The built application must not force its bundled libraries on subprocesses."""

from __future__ import annotations

import os
import subprocess
import sys

import pytest

from repo_doctor import cli, frozen


def test_restores_original_library_path() -> None:
    env = {
        "LD_LIBRARY_PATH": "/opt/app/_internal:/home/user/lib",
        "LD_LIBRARY_PATH_ORIG": "/home/user/lib",
    }
    frozen.restore_library_path(env, frozen=True)
    assert env == {"LD_LIBRARY_PATH": "/home/user/lib"}


def test_removes_library_path_set_only_by_bootloader() -> None:
    env = {"LD_LIBRARY_PATH": "/opt/app/_internal", "PATH": "/usr/bin"}
    frozen.restore_library_path(env, frozen=True)
    assert env == {"PATH": "/usr/bin"}


def test_keeps_empty_original_value() -> None:
    env = {"LD_LIBRARY_PATH": "/opt/app/_internal", "LD_LIBRARY_PATH_ORIG": ""}
    frozen.restore_library_path(env, frozen=True)
    assert env == {"LD_LIBRARY_PATH": ""}


def test_not_frozen_leaves_user_library_path_alone() -> None:
    env = {"LD_LIBRARY_PATH": "/home/user/lib", "LD_LIBRARY_PATH_ORIG": "/x"}
    frozen.restore_library_path(env, frozen=False)
    assert env == {"LD_LIBRARY_PATH": "/home/user/lib", "LD_LIBRARY_PATH_ORIG": "/x"}


def test_detects_frozen_from_sys(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delattr(sys, "frozen", raising=False)
    assert not frozen.is_frozen()
    monkeypatch.setattr(sys, "frozen", True, raising=False)
    assert frozen.is_frozen()


def test_cli_main_cleans_environment_for_subprocesses(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(sys, "frozen", True, raising=False)
    monkeypatch.setenv("LD_LIBRARY_PATH", "/opt/app/_internal")
    monkeypatch.delenv("LD_LIBRARY_PATH_ORIG", raising=False)
    assert cli.main(["--version"]) == 0
    assert "LD_LIBRARY_PATH" not in os.environ
    child = subprocess.run(
        [sys.executable, "-c", "import os; print(os.environ.get('LD_LIBRARY_PATH', '-'))"],
        capture_output=True,
        text=True,
        check=True,
    )
    assert child.stdout.strip() == "-"
