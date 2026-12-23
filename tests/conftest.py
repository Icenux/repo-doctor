from __future__ import annotations

import os
import time
from collections.abc import Iterator
from pathlib import Path

import pytest

from repo_doctor import httpclient, netpolicy
from repo_doctor.gitwrap import (
    _allow_protocols,
    configure_ssh,
    reset_abort,
    reset_ssh_cache,
)
from repo_doctor.masking import REGISTRY

os.environ["TZ"] = "UTC"  # deterministic times in snapshots
time.tzset()


@pytest.fixture(autouse=True)
def _isolated_env(
    tmp_path_factory: pytest.TempPathFactory, monkeypatch: pytest.MonkeyPatch
) -> Iterator[None]:
    """Every test has its own XDG directories and HOME and never touches the real configuration."""
    home = tmp_path_factory.mktemp("home")
    # retries of transient HTTP failures without real pauses (tests mock the network)
    monkeypatch.setattr(httpclient, "RETRY_DELAYS", (0.0, 0.0))
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("XDG_CONFIG_HOME", str(home / ".config"))
    monkeypatch.setenv("XDG_CACHE_HOME", str(home / ".cache"))
    monkeypatch.setenv("XDG_DATA_HOME", str(home / ".local/share"))
    monkeypatch.setenv("GIT_CONFIG_NOSYSTEM", "1")
    monkeypatch.setenv("GIT_CONFIG_GLOBAL", str(home / ".gitconfig"))
    (home / ".gitconfig").write_text(
        "[user]\n\tname = Test Tester\n\temail = test@example.invalid\n[init]\n\tdefaultBranch = main\n"
    )
    monkeypatch.delenv("GITHUB_TOKEN", raising=False)
    monkeypatch.setenv("GIT_CONFIG_SYSTEM", "/dev/null")
    monkeypatch.delenv("GIT_SSH_COMMAND", raising=False)
    # the developer's editor from the environment would change Settings and the command run;
    # a non-existent editor gives the same output on every machine (even without vi)
    monkeypatch.delenv("VISUAL", raising=False)
    monkeypatch.setenv("EDITOR", "repo-doctor-test-editor")
    configure_ssh(batch_mode=True)
    reset_ssh_cache()
    _allow_protocols()
    netpolicy.configure([])
    # the SSH probe of the "connection test" would go to the network – tests replace it explicitly
    monkeypatch.setattr("repo_doctor.sshhelp.run_probe", lambda url: None)
    # gitleaks in the developer's PATH would switch the secret scan to another scanner and the
    # result of the suite would depend on the machine; the gitleaks branch is tested by tests
    # that fake it explicitly
    monkeypatch.setattr("repo_doctor.secrets_scan.gitleaks_available", lambda: False)
    monkeypatch.setattr("repo_doctor.checks.secrets.gitleaks_available", lambda: False)
    yield
    REGISTRY.clear()
    reset_abort()
    configure_ssh(batch_mode=True)
    _allow_protocols()
    netpolicy.configure([])


@pytest.fixture
def home() -> Path:
    return Path.home()


@pytest.fixture
def allow_file() -> Iterator[None]:
    """Internal test switch: allows the `file` protocol (local upstream without network)."""
    _allow_protocols("file")
    yield
    _allow_protocols()
