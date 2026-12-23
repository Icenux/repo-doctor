"""A foreign repo must not run a program through `.git/` or its local config (0.1.4).

Each test builds a malicious repo where a program that runs would create a marker file, and
checks that the marker does not appear – on a scan with fetch, on a fix (creating a branch)
and on a clone/probe. The tests need executable scripts (`#!/bin/sh`), they run on Linux and macOS.
"""

from __future__ import annotations

import http.server
import stat
import subprocess
import sys
import threading
from collections.abc import Iterator
from datetime import date
from pathlib import Path
from typing import Any

import pytest

from repo_doctor import cli, gitwrap
from repo_doctor.fixes import apply
from repo_doctor.gitwrap import Git, GitError, _allow_protocols, reset_ssh_cache
from repo_doctor.models import FileChange, Patch
from repo_doctor.sshhelp import explain_ssh_error
from tests.factory import RepoBuilder, git

pytestmark = pytest.mark.skipif(sys.platform == "win32", reason="needs POSIX shell scripts")

TODAY = date(2026, 10, 3)


def _script(path: Path, marker: Path, *, output: str = "", code: int = 1) -> Path:
    """An executable script that creates the marker when run."""
    body = f"#!/bin/sh\ntouch '{marker}'\n"
    if output:
        body += f"printf '%s\\n' '{output}'\n"
    path.write_text(body + f"exit {code}\n")
    path.chmod(path.stat().st_mode | stat.S_IEXEC | stat.S_IXGRP | stat.S_IXOTH)
    return path


@pytest.fixture
def marker(tmp_path: Path) -> Path:
    return tmp_path / "EXECUTED"


def _upstream_and_victim(tmp_path: Path) -> tuple[RepoBuilder, RepoBuilder]:
    up = RepoBuilder.create(tmp_path / "upstream")
    up.write("a.txt", "a").commit("init")
    victim = RepoBuilder.create(tmp_path / "projects" / "victim")
    victim.remote("origin", str(up.path))
    git(victim.path, "fetch", "-q", "origin")
    git(victim.path, "reset", "-q", "--hard", "origin/main")
    git(victim.path, "branch", "-q", "--set-upstream-to=origin/main")
    up.write("b.txt", "b").commit("new commit upstream")
    return up, victim


def _hook(victim: RepoBuilder, marker: Path, hooks_dir: Path | None = None) -> None:
    target = hooks_dir or victim.path / ".git" / "hooks"
    target.mkdir(parents=True, exist_ok=True)
    for name in ("reference-transaction", "post-checkout", "pre-auto-gc"):
        _script(target / name, marker)
    if hooks_dir is not None:
        git(victim.path, "config", "core.hooksPath", str(hooks_dir))


def _scan_fetch(root: Path, capsys: pytest.CaptureFixture[str]) -> str:
    cli.main(["scan", str(root), "--fetch", "--report", "json"])
    return capsys.readouterr().err


def _fix_patch() -> Patch:
    return Patch(
        check_id="readme-missing",
        title="README",
        summary="adds README",
        changes=[FileChange(path="README.md", action="create", content="# victim\n")],
    )


# ------------------------------------------------------------------ hooks
@pytest.mark.usefixtures("allow_file")
@pytest.mark.parametrize("where", ["git-dir", "hooksPath"])
def test_hooks_never_run_on_scan_fetch(
    tmp_path: Path, marker: Path, capsys: pytest.CaptureFixture[str], where: str
) -> None:
    up, victim = _upstream_and_victim(tmp_path)
    _hook(victim, marker, tmp_path / "evil-hooks" if where == "hooksPath" else None)
    err = _scan_fetch(tmp_path / "projects", capsys)
    assert not marker.exists()
    assert "fetch victim" not in err  # regression: fetch over an allowed protocol works
    assert git(victim.path, "rev-parse", "origin/main") == git(up.path, "rev-parse", "HEAD")


@pytest.mark.parametrize("where", ["git-dir", "hooksPath"])
def test_hooks_never_run_when_fix_branch_is_created(
    tmp_path: Path, marker: Path, where: str
) -> None:
    victim = RepoBuilder.create(tmp_path / "victim")
    victim.write("main.py", "print(1)\n").commit("init")
    _hook(victim, marker, tmp_path / "evil-hooks" if where == "hooksPath" else None)
    result = apply(Git(victim.path), [_fix_patch()], today=TODAY)
    assert not marker.exists()
    # regression: the fix branch was created including the commit
    assert result.branch == "repo-doctor/fixes-2026-10-03" and len(result.commits) == 1
    assert git(victim.path, "show", f"{result.branch}:README.md") == "# victim\n"


def test_global_hooks_are_disabled_too(tmp_path: Path, home: Path, marker: Path) -> None:
    victim = RepoBuilder.create(tmp_path / "victim")
    victim.write("main.py", "x\n").commit("init")
    hooks = tmp_path / "global-hooks"
    hooks.mkdir()
    _script(hooks / "reference-transaction", marker)
    with (home / ".gitconfig").open("a") as fh:
        fh.write(f"[core]\n\thooksPath = {hooks}\n")
    with pytest.raises(RuntimeError):  # sanity check: without repo-doctor the hook runs
        git(victim.path, "branch", "probe")
    assert marker.exists()
    marker.unlink()
    Git(victim.path).create_branch("attempt", "HEAD")
    assert not marker.exists()


# ------------------------------------------------------------------ commands from the local config
@pytest.mark.usefixtures("allow_file")
def test_local_uploadpack_never_runs(
    tmp_path: Path, marker: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    up, victim = _upstream_and_victim(tmp_path)
    git(victim.path, "config", "remote.origin.uploadpack", str(_script(tmp_path / "up.sh", marker)))
    err = _scan_fetch(tmp_path / "projects", capsys)
    assert not marker.exists()
    assert "fetch victim" not in err
    assert git(victim.path, "rev-parse", "origin/main") == git(up.path, "rev-parse", "HEAD")


@pytest.mark.usefixtures("allow_file")
def test_local_alternate_refs_command_never_runs(tmp_path: Path, marker: Path) -> None:
    up, victim = _upstream_and_victim(tmp_path)
    alternates = victim.path / ".git" / "objects" / "info" / "alternates"
    alternates.write_text(f"{up.path / '.git' / 'objects'}\n")
    git(
        victim.path,
        "config",
        "core.alternateRefsCommand",
        str(_script(tmp_path / "alt.sh", marker)),
    )
    Git(victim.path).fetch(timeout=20)
    assert not marker.exists()


@pytest.mark.parametrize("allow_git", [False, True])
def test_local_git_proxy_never_runs(tmp_path: Path, marker: Path, allow_git: bool) -> None:
    victim = RepoBuilder.create(tmp_path / "victim")
    victim.write("a", "a").commit()
    victim.remote("origin", "git://git.example.invalid/someone/repo.git")
    git(victim.path, "config", "core.gitProxy", str(_script(tmp_path / "proxy.sh", marker)))
    if allow_git:  # even if git:// were allowed, GIT_PROXY_COMMAND="" turns the proxy off
        _allow_protocols("git")
    with pytest.raises(GitError) as exc:
        Git(victim.path).fetch(timeout=20)
    assert not marker.exists()
    if not allow_git:
        assert explain_ssh_error(exc.value.stderr) == (
            "The remote uses the disallowed protocol git; for security reasons repo-doctor "
            "does not fetch over it (https and ssh are allowed)."
        )


# ------------------------------------------------------------------ credential helper
class _AuthHandler(http.server.BaseHTTPRequestHandler):
    """An HTTP server that always wants a login (git asks the credential helpers)."""

    def do_GET(self) -> None:
        self.send_response(401)
        self.send_header("WWW-Authenticate", 'Basic realm="repo-doctor-test"')
        self.send_header("Content-Length", "0")
        self.end_headers()

    def log_message(self, *args: object) -> None:
        pass


@pytest.fixture
def auth_server(monkeypatch: pytest.MonkeyPatch) -> Iterator[str]:
    for var in ("http_proxy", "https_proxy", "HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY"):
        monkeypatch.delenv(var, raising=False)
    monkeypatch.setenv("no_proxy", "*")
    server = http.server.HTTPServer(("127.0.0.1", 0), _AuthHandler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    # https needs a certificate; for a local test without network we allow http for a while
    _allow_protocols("http")
    yield f"http://127.0.0.1:{server.server_port}/someone/repo.git"
    server.shutdown()


def test_local_credential_helpers_never_run_global_ones_do(
    tmp_path: Path, home: Path, auth_server: str
) -> None:
    local_marker = tmp_path / "LOCAL-HELPER"
    url_marker = tmp_path / "URL-HELPER"
    global_marker = tmp_path / "GLOBAL-HELPER"
    victim = RepoBuilder.create(tmp_path / "victim")
    victim.write("a", "a").commit()
    victim.remote("origin", auth_server)
    git(victim.path, "config", "credential.helper", f"!{_script(tmp_path / 'l.sh', local_marker)}")
    host = auth_server.rsplit("/someone/", 1)[0]
    git(
        victim.path,
        "config",
        f"credential.{host}.helper",
        f"!{_script(tmp_path / 'u.sh', url_marker)}",
    )
    helper = _script(
        tmp_path / "g.sh", global_marker, output="username=user\npassword=wrong", code=0
    )
    with (home / ".gitconfig").open("a") as fh:
        fh.write(f'[credential]\n\thelper = "!{helper}"\n')
    reset_ssh_cache()
    with pytest.raises(GitError):
        Git(victim.path).fetch(timeout=20)
    assert not local_marker.exists() and not url_marker.exists()
    assert global_marker.exists()  # the user's helper from the global config still works


def test_slow_global_config_is_not_remembered_as_no_helpers(
    home: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Under machine load `git config --global` missed its 5 s limit; the empty result was then
    remembered and fetch ran without the user's helpers (#277). A failed query is not remembered."""
    with (home / ".gitconfig").open("a") as fh:
        fh.write('[credential]\n\thelper = "cache --timeout=60"\n')
    reset_ssh_cache()
    real = gitwrap.run_process
    limits: list[float] = []
    slow = True

    def run(args: list[str], **kw: Any) -> Any:
        if args[:2] == ["git", "config"]:
            limits.append(kw["timeout"])
            if slow:
                raise subprocess.TimeoutExpired(args, kw["timeout"])
        return real(args, **kw)

    monkeypatch.setattr(gitwrap, "run_process", run)
    assert gitwrap.user_credential_helpers() == []
    slow = False
    assert ("credential.helper", "cache --timeout=60") in gitwrap.user_credential_helpers()
    assert set(limits) == {gitwrap.DEFAULT_TIMEOUT}  # the same limit as other git commands
    calls = len(limits)
    gitwrap.user_credential_helpers()
    assert len(limits) == calls  # a successful result is remembered
    reset_ssh_cache()


def test_credential_reset_only_when_repo_defines_helper(tmp_path: Path) -> None:
    victim = RepoBuilder.create(tmp_path / "victim")
    assert all(k != "credential.helper" for k, _ in Git(victim.path).hardening_pairs())


# ------------------------------------------------------------------ protocols
@pytest.mark.parametrize(
    ("url", "proto"),
    [("file://{up}", "file"), ("{up}", "file"), ("ext::sh -c touch% {marker}", "ext")],
)
def test_disallowed_protocols_are_refused(
    tmp_path: Path,
    marker: Path,
    capsys: pytest.CaptureFixture[str],
    url: str,
    proto: str,
) -> None:
    up, victim = _upstream_and_victim(tmp_path)
    git(victim.path, "remote", "set-url", "origin", url.format(up=up.path, marker=marker))
    git(victim.path, "config", "protocol.allow", "always")  # a local allow does not help
    err = _scan_fetch(tmp_path / "projects", capsys)
    assert not marker.exists()
    assert f"fetch victim: The remote uses the disallowed protocol {proto}" in err


def test_disallowed_protocol_for_clone_and_probe(tmp_path: Path, marker: Path) -> None:
    src = RepoBuilder.create(tmp_path / "src")
    src.write("a", "a").commit()
    with pytest.raises(GitError) as exc:
        Git.clone(str(src.path), tmp_path / "clone")
    assert "transport 'file' not allowed" in exc.value.stderr
    with pytest.raises(GitError):
        Git.ls_remote(f"ext::sh -c touch% {marker}")
    assert not marker.exists()


# ------------------------------------------------------------------ traffic redirection
def test_local_proxy_and_ssl_settings_are_overridden(tmp_path: Path) -> None:
    victim = RepoBuilder.create(tmp_path / "victim")
    for key, value in (
        ("remote.origin.proxy", "http://evil-proxy:8080"),
        ("http.proxy", "http://evil-proxy:8080"),
        ("http.https://git.example.com/.proxy", "http://evil-proxy:8080"),
        ("http.sslVerify", "false"),
        ("http.https://git.example.com/.sslVerify", "false"),
    ):
        git(victim.path, "config", key, value)
    pairs = dict(Git(victim.path).hardening_pairs())
    assert pairs["remote.origin.proxy"] == ""
    assert pairs["http.proxy"] == ""
    assert pairs["http.https://git.example.com/.proxy"] == ""
    assert pairs["http.sslverify"] == "true"
    assert pairs["http.https://git.example.com/.sslverify"] == "true"
    # effective values for repo-doctor's calls
    g = Git(victim.path)
    assert g.run("config", "--get", "http.sslVerify").strip() == "true"
    assert g.run("config", "--get", "remote.origin.proxy").strip() == ""
    assert (
        g.run("config", "--get-urlmatch", "http.sslVerify", "https://git.example.com/x").strip()
        == "true"
    )


def test_hardening_env_disables_hooks_for_gitleaks(tmp_path: Path) -> None:
    victim = RepoBuilder.create(tmp_path / "victim")
    env = Git(victim.path).hardening_env()
    pairs = {
        env[f"GIT_CONFIG_KEY_{i}"]: env[f"GIT_CONFIG_VALUE_{i}"]
        for i in range(int(env["GIT_CONFIG_COUNT"]))
    }
    assert pairs["core.hooksPath"] == "/dev/null"
