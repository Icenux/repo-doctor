"""SSH command for git: respects the user's core.sshCommand, never a local one from someone else's repo."""

from __future__ import annotations

from pathlib import Path

import pytest

from repo_doctor.config import ConfigStore
from repo_doctor.gitwrap import Git, GitError, configure_ssh, git_env, reset_ssh_cache, ssh_command
from tests.factory import RepoBuilder, git


def _global_config(home: Path, text: str) -> None:
    (home / ".gitconfig").write_text((home / ".gitconfig").read_text() + text)


def test_default_without_global_config() -> None:
    assert ssh_command() == "ssh -o BatchMode=yes"
    assert git_env()["GIT_SSH_COMMAND"] == "ssh -o BatchMode=yes"


def test_global_ssh_command_is_used(home: Path) -> None:
    _global_config(home, "[core]\n\tsshCommand = ssh -i /tmp/key -F /tmp/ssh_config_git\n")
    reset_ssh_cache()
    assert git_env()["GIT_SSH_COMMAND"] == "ssh -i /tmp/key -F /tmp/ssh_config_git -o BatchMode=yes"


def test_environment_wins_over_global(home: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    _global_config(home, "[core]\n\tsshCommand = ssh -i /tmp/key\n")
    monkeypatch.setenv("GIT_SSH_COMMAND", "ssh -i /tmp/from-env")
    reset_ssh_cache()
    assert ssh_command() == "ssh -i /tmp/from-env -o BatchMode=yes"


def test_batch_mode_can_be_disabled(home: Path, tmp_path: Path) -> None:
    _global_config(home, "[core]\n\tsshCommand = /usr/local/bin/ssh-wrapper\n")
    configure_ssh(batch_mode=False)
    assert ssh_command() == "/usr/local/bin/ssh-wrapper"
    cfg = tmp_path / "config.toml"
    cfg.write_text("ssh_batch_mode = false\n")
    assert ConfigStore(cfg).load().ssh_batch_mode is False


def test_cached_once_per_run(home: Path) -> None:
    first = ssh_command()
    _global_config(home, "[core]\n\tsshCommand = ssh -i /tmp/pozdeji\n")
    assert ssh_command() == first  # cache – the config is queried only once per run
    reset_ssh_cache()
    assert "pozdeji" in ssh_command()


def test_query_failure_falls_back(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    monkeypatch.setenv("PATH", str(tmp_path))  # git is not available
    reset_ssh_cache()
    assert ssh_command() == "ssh -o BatchMode=yes"


def test_local_ssh_command_of_foreign_repo_never_runs(home: Path, tmp_path: Path) -> None:
    """A malicious local core.sshCommand is not used – the global (trusted) one runs."""
    local_marker = tmp_path / "LOCAL-RAN"
    global_marker = tmp_path / "GLOBAL-RAN"
    # in .gitconfig `;` starts a comment – so the value goes in quotes
    _global_config(home, f"[core]\n\tsshCommand = \"sh -c 'touch {global_marker}; exit 1'\"\n")
    reset_ssh_cache()
    rb = RepoBuilder.create(tmp_path / "foreign")
    rb.write("a", "a").commit()
    # no port: for git the `sh` wrapper is the "simple" variant, which cannot pass a port
    git(rb.path, "remote", "add", "origin", "ssh://git@git.example.invalid/o/r.git")
    git(rb.path, "config", "core.sshCommand", f"sh -c 'touch {local_marker}; exit 1'")
    with pytest.raises(GitError):
        Git(rb.path).fetch(timeout=20)
    assert global_marker.exists()
    assert not local_marker.exists()


def test_ssh_command_from_include(home: Path) -> None:
    inc = home / ".config" / "git" / "ssh.inc"
    inc.parent.mkdir(parents=True)
    inc.write_text("[core]\n\tsshCommand = ssh -i /tmp/included\n")
    _global_config(home, f"[include]\n\tpath = {inc}\n")
    reset_ssh_cache()
    assert ssh_command() == "ssh -i /tmp/included -o BatchMode=yes"


def test_include_if_gitdir_is_not_used(home: Path, tmp_path: Path) -> None:
    repo = RepoBuilder.create(tmp_path / "pracovni")
    inc = home / "prace.inc"
    inc.write_text("[core]\n\tsshCommand = ssh -i /tmp/pracovni\n")
    _global_config(home, f'[includeIf "gitdir:{repo.path}/"]\n\tpath = {inc}\n')
    reset_ssh_cache()
    assert ssh_command() == "ssh -o BatchMode=yes"


def test_direct_global_value_unchanged(home: Path) -> None:
    _global_config(home, "[core]\n\tsshCommand = ssh -i /tmp/direct\n")
    reset_ssh_cache()
    assert ssh_command() == "ssh -i /tmp/direct -o BatchMode=yes"


def test_cwd_inside_malicious_repo_is_ignored(
    home: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A query run from a repo (process and HOME inside the repo) does not use the local core.sshCommand."""
    evil = RepoBuilder.create(tmp_path / "evil")
    git(evil.path, "config", "core.sshCommand", "touch /tmp/evil-ssh")
    monkeypatch.chdir(evil.path)
    reset_ssh_cache()
    assert ssh_command() == "ssh -o BatchMode=yes"
    # even when the home folder itself is a git repo with a malicious local value
    git(home, "init", "-q")
    git(home, "config", "core.sshCommand", "touch /tmp/evil-home")
    reset_ssh_cache()
    assert ssh_command() == "ssh -o BatchMode=yes"
