"""Thin, tested wrapper around the `git` command.

Principles:
- always an argument list (no shell), always a timeout,
- `GIT_OPTIONAL_LOCKS=0` so read commands (e.g. `status`) do not write the index,
- `core.fsmonitor=false` and disabled external diffs/textconv so git does not run programs
  from a foreign repo's config,
- user-supplied paths and ref names always go after `--` / `--end-of-options`,
- error messages are redacted before propagation (tokens in remote URLs).
"""

from __future__ import annotations

import contextlib
import os
import re
import signal
import subprocess
import tempfile
import threading
from collections.abc import Iterator, Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path

from repo_doctor.identity import merge_people
from repo_doctor.masking import redact, redact_url_credentials

DEFAULT_TIMEOUT = 30.0

_SAFE_CONFIG = (
    "-c",
    "core.fsmonitor=false",
    "-c",
    "core.pager=cat",
    "-c",
    "color.ui=false",
    "-c",
    "diff.external=",
    "-c",
    "log.showSignature=false",
    "-c",
    "core.quotePath=false",
    # No hooks – neither from `.git/hooks` nor from a local or global `core.hooksPath`
    # (`reference-transaction` would otherwise run on fetch and `git branch`). `/dev/null` is not
    # a directory, so git finds no hook.
    "-c",
    "core.hooksPath=/dev/null",
)

# Network protocols git may use (GIT_ALLOW_PROTOCOL takes precedence even over a local
# `protocol.*.allow`). `file`, `ext`, `git` (unencrypted, runs `core.gitProxy`) and `http`
# are forbidden. Tests may temporarily add `file` via `_allow_protocols`.
ALLOWED_PROTOCOLS = ("https", "ssh")
_extra_protocols: tuple[str, ...] = ()


def _allow_protocols(*extra: str) -> None:
    """Tests only: temporarily allow extra protocols (e.g. `file` for a local upstream)."""
    global _extra_protocols
    _extra_protocols = tuple(extra)


def allowed_protocols() -> str:
    return ":".join((*ALLOWED_PROTOCOLS, *_extra_protocols))


def network_options(urls: Sequence[str]) -> tuple[list[str], dict[str, str]]:
    """Git options for a network operation that may connect to `urls`.

    If all `http://` URLs have a host from `allow_http_hosts`, the `http` protocol is allowed
    for this single command – and following redirects is turned off at the same time, so an
    allowed host cannot send git to another (not allowed) http host. Otherwise only https and
    ssh remain.
    """
    from repo_doctor import netpolicy

    if not netpolicy.http_allowed_for(urls):
        return [], {}
    return (
        ["-c", "http.followRedirects=false"],
        {"GIT_ALLOW_PROTOCOL": allowed_protocols() + ":http"},
    )


# Default value that fetch/ls-remote/clone pass explicitly: `remote.*.uploadpack` from the
# local config cannot be overridden with `-c` (git takes the first value, not the last).
UPLOAD_PACK = "--upload-pack=git-upload-pack"


def _clean(text: str) -> str:
    return redact_url_credentials(redact(text))


DUBIOUS_OWNERSHIP = "detected dubious ownership"

# Keys of a repo's local config that would run a program or redirect network traffic.
# Each one found is overridden with a safe value for every call (`hardening_pairs`).
_HARDEN_REGEX = (
    r"^(filter|diff|merge)\..*\.(clean|smudge|process|textconv|command|driver)$"
    r"|^core\.(sshcommand|editor|pager|askpass|alternaterefscommand)$"
    r"|^remote\..*\.proxy$"
    r"|^http\.(.*\.)?(proxy|sslverify|followredirects)$"
    r"|^credential\.(.*\.)?helper$"
)
# Key name that can safely be passed as `-c key=value` (including a URL in the subsection).
_SAFE_KEY = re.compile(r"[A-Za-z0-9_.\-]+(\.[^=\s]+)?")


class GitError(RuntimeError):
    """A git command failed (the message is always redacted)."""

    def __init__(self, args: Sequence[str], returncode: int, stderr: str) -> None:
        self.git_args = [_clean(a) for a in args]
        self.returncode = returncode
        self.stderr = _clean(stderr.strip())
        super().__init__(
            f"git {' '.join(self.git_args[:3])} selhal ({returncode}): {self.stderr[:300]}"
        )


class GitTimeout(GitError):
    def __init__(self, args: Sequence[str], timeout: float) -> None:
        super().__init__(args, -1, f"timeout of {timeout:g} s exceeded")
        self.timeout = timeout


class GitNotFound(GitError):
    def __init__(self) -> None:
        super().__init__(["git"], 127, "the git command was not found in PATH")


class GitAborted(GitError):
    def __init__(self, args: Sequence[str]) -> None:
        super().__init__(args, -1, "interrupted – the application is shutting down")


# ---------------------------------------------------------------------- abort
# Running subprocesses (git, gitleaks). When the TUI closes, `abort_all()` terminates them and
# refuses further starts, so scan threads finish right away and the interpreter does not wait.
_LIVE: set[subprocess.Popen[bytes]] = set()
_LIVE_LOCK = threading.Lock()
_ABORTED = threading.Event()
_KILL_GRACE = 2.0


def abort_all() -> None:
    """Terminate all registered subprocesses (SIGTERM, SIGKILL after a while) and block new ones."""
    with _LIVE_LOCK:
        _ABORTED.set()
        procs = list(_LIVE)
    for proc in procs:
        _signal(proc, kill=False)
    if procs:
        # after SIGTERM git cleans up its locks (index.lock); whoever does not respond gets SIGKILL
        timer = threading.Timer(_KILL_GRACE, _kill_all, (procs,))
        timer.daemon = True
        timer.start()


def reset_abort() -> None:
    """Allow starting subprocesses again (new app instance, tests)."""
    _ABORTED.clear()


def aborted() -> bool:
    return _ABORTED.is_set()


def _kill_all(procs: list[subprocess.Popen[bytes]]) -> None:
    for proc in procs:
        _signal(proc, kill=True)


def _signal(proc: subprocess.Popen[bytes], *, kill: bool) -> None:
    """Signal the whole process group – children (ssh, pack-objects) would otherwise hold the pipes."""
    if proc.poll() is not None:
        return
    with contextlib.suppress(OSError):  # the process has already exited
        os.killpg(proc.pid, signal.SIGKILL if kill else signal.SIGTERM)


def _track(proc: subprocess.Popen[bytes]) -> None:
    with _LIVE_LOCK:
        _LIVE.add(proc)
        if _ABORTED.is_set():  # abort_all() ran between the check and the start
            _signal(proc, kill=False)


def _untrack(proc: subprocess.Popen[bytes]) -> None:
    with _LIVE_LOCK:
        _LIVE.discard(proc)


def run_process(
    cmd: Sequence[str],
    *,
    timeout: float,
    env: Mapping[str, str] | None = None,
    input: bytes | None = None,
    cwd: Path | None = None,
) -> subprocess.CompletedProcess[bytes]:
    """Like `subprocess.run(capture_output=True)`, but the process can be stopped via `abort_all()`.

    On timeout kills the process and raises `subprocess.TimeoutExpired`, on abort
    `GitAborted`.
    """
    if _ABORTED.is_set():
        raise GitAborted(cmd)
    with subprocess.Popen(
        list(cmd),
        stdin=subprocess.PIPE if input is not None else subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        env=env,
        cwd=cwd,
        start_new_session=True,
    ) as proc:
        _track(proc)
        try:
            out, err = proc.communicate(input, timeout=timeout)
        except subprocess.TimeoutExpired:
            _signal(proc, kill=True)
            proc.communicate()
            raise
        finally:
            _untrack(proc)
    if _ABORTED.is_set():
        raise GitAborted(cmd)
    return subprocess.CompletedProcess(list(cmd), proc.returncode, out, err)


_SSH_LOCK = threading.Lock()
_ssh_command: str | None = None
_ssh_batch_mode = True


def configure_ssh(*, batch_mode: bool) -> None:
    """Set whether `-o BatchMode=yes` is appended to the SSH command (option `ssh_batch_mode`)."""
    global _ssh_batch_mode, _ssh_command
    with _SSH_LOCK:
        _ssh_batch_mode = batch_mode
        _ssh_command = None


def reset_ssh_cache() -> None:
    """Clear the cached values from the global config (SSH command, credential helpers, identity)."""
    global _ssh_command, _credential_helpers, _identity
    with _SSH_LOCK:
        _ssh_command = None
        _credential_helpers = None
        _identity = None


_identity: tuple[frozenset[str], frozenset[str]] | None = None


def user_identity() -> tuple[frozenset[str], frozenset[str]]:
    """(names, e-mails) of the user from the global and system config (`user.name`, `user.email`).

    Never from a repo's local config – that can belong to anyone. Cached per run.
    """
    global _identity
    with _SSH_LOCK:
        if _identity is None:
            names: set[str] = set()
            emails: set[str] = set()
            for scope in ("--global", "--system"):
                name = _user_config_query(scope, "--get", "user.name").strip()
                email = _user_config_query(scope, "--get", "user.email").strip()
                if name:
                    names.add(name.casefold())
                if email:
                    emails.add(email.casefold())
            _identity = (frozenset(names), frozenset(emails))
        return _identity


_credential_helpers: list[tuple[str, str]] | None = None


def _user_config_query(scope: str, *args: str, timeout: float = 5.0) -> str:
    return _user_config_lookup(scope, *args, timeout=timeout) or ""


def _user_config_lookup(scope: str, *args: str, timeout: float = 5.0) -> str | None:
    """Value from the global/system config; `None` when git could not be run or did not answer in
    time (unlike an empty string, which means the key is not set)."""
    env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_CONFIG_PARAMETERS")}
    env.update({"GIT_TERMINAL_PROMPT": "0", "LC_ALL": "C"})
    try:
        proc = run_process(
            ["git", "config", scope, "--includes", *args],
            timeout=timeout,
            env=env,
            cwd=Path.home() if Path.home().is_dir() else Path("/"),
        )
    except (subprocess.TimeoutExpired, FileNotFoundError, OSError, GitAborted):
        return None
    if proc.returncode not in (0, 1):  # 1 = key is not set
        return None
    return proc.stdout.decode("utf-8", "replace") if proc.returncode == 0 else ""


def user_credential_helpers() -> list[tuple[str, str]]:
    """`credential.helper` and `credential.<url>.helper` from the system and global config.

    The order matches git (system, then user). Used to restore the user's helpers after the
    reset that drops helpers from a foreign repo's local config. Cached per run – only a
    successful query: when git does not answer in time (machine under load), this fetch runs
    without the user's helpers and the next one asks again (#277). The timeout is the same as
    for other git commands.
    """
    global _credential_helpers
    with _SSH_LOCK:
        if _credential_helpers is None:
            pairs: list[tuple[str, str]] = []
            complete = True
            for scope in ("--system", "--global"):
                out = _user_config_lookup(
                    scope, "--get-regexp", r"^credential\..*helper$", timeout=DEFAULT_TIMEOUT
                )
                if out is None:
                    complete = False
                    continue
                for line in out.splitlines():
                    key, _, value = line.partition(" ")
                    if key and _SAFE_KEY.fullmatch(key) and "\n" not in value:
                        pairs.append((key, value))
            if not complete:
                return pairs
            _credential_helpers = pairs
        return list(_credential_helpers)


def _user_ssh_command(timeout: float = 5.0) -> str | None:
    """`core.sshCommand` from the global and system config – never from a repo's local config.

    `--includes` also loads files included via `[include]` (the user's config is trusted);
    the query runs in the home folder, outside the scanned repos. A conditional
    `[includeIf "gitdir:…"]` is not evaluated outside a repository – repo-doctor does not use
    such a setting; it belongs in `GIT_SSH_COMMAND` or `~/.ssh/config`.
    """
    for scope in ("--global", "--system"):
        value = _user_config_query(scope, "--get", "core.sshCommand", timeout=timeout).strip()
        if value:
            return value
    return None


def ssh_command() -> str:
    """SSH command for git: environment → global/system `core.sshCommand` → `ssh`.

    Unless `ssh_batch_mode = false`, `-o BatchMode=yes` is appended to it, so git never asks
    for a password or host key confirmation and the TUI does not freeze. Options after the
    command name also work for `ssh -i … -F …`; a wrapper script must pass the arguments on.
    """
    global _ssh_command
    with _SSH_LOCK:
        if _ssh_command is None:
            base = os.environ.get("GIT_SSH_COMMAND", "").strip() or _user_ssh_command() or "ssh"
            _ssh_command = f"{base} -o BatchMode=yes" if _ssh_batch_mode else base
        return _ssh_command


def git_env(extra: Mapping[str, str] | None = None) -> dict[str, str]:
    env = dict(os.environ)
    env.update(
        {
            "GIT_TERMINAL_PROMPT": "0",
            "GIT_OPTIONAL_LOCKS": "0",
            "LC_ALL": "C",
            "LANG": "C",
            "GIT_PAGER": "cat",
            "PAGER": "cat",
            "GIT_EDITOR": "true",
            # The variable takes precedence over core.sshCommand – so a foreign repo's local
            # core.sshCommand never applies (hardening also overrides it).
            "GIT_SSH_COMMAND": ssh_command(),
            # Only allowed network protocols (also blocks `ext::`, local paths and `file://`).
            "GIT_ALLOW_PROTOCOL": allowed_protocols(),
            # An empty variable disables `core.gitProxy` – it cannot be overridden with `-c` (git
            # uses the first value found, which may be the one from the repo's local config).
            "GIT_PROXY_COMMAND": "",
        }
    )
    # Variables that could redirect git outside the scanned repo.
    for var in ("GIT_DIR", "GIT_WORK_TREE", "GIT_INDEX_FILE", "GIT_CEILING_DIRECTORIES"):
        env.pop(var, None)
    if extra:
        env.update(extra)
    return env


@dataclass(frozen=True)
class StatusSummary:
    staged: int = 0
    modified: int = 0
    untracked: int = 0
    conflicted: int = 0
    paths: tuple[str, ...] = ()

    @property
    def dirty(self) -> int:
        return self.staged + self.modified + self.untracked + self.conflicted


@dataclass(frozen=True)
class BranchInfo:
    name: str
    sha: str
    committer_ts: int
    upstream: str | None = None
    ahead: int = 0
    behind: int = 0
    upstream_gone: bool = False


@dataclass(frozen=True)
class StashInfo:
    ref: str
    timestamp: int
    message: str


@dataclass
class TreeEntry:
    path: str
    size: int
    sha: str


@dataclass
class IndexEntry:
    path: str
    mode: str  # "100644", "120000" (symlink), "160000" (submodule)
    sha: str


@dataclass
class EolInfo:
    path: str
    index: str  # "lf", "crlf", "mixed", "none", "-text"
    attr: str  # e.g. "text=auto", empty string without an attribute


@dataclass
class CommitRef:
    sha: str
    timestamp: int
    extra: dict[str, str] = field(default_factory=dict)


class Git:
    """Operations on one repository."""

    def __init__(self, path: Path | str, timeout: float = DEFAULT_TIMEOUT) -> None:
        self.path = Path(path)
        self.timeout = timeout
        self._hardening: list[tuple[str, str]] | None = None

    # ------------------------------------------------------------------ low level
    def _cmd(self, args: Sequence[str]) -> list[str]:
        return ["git", "--no-pager", *_SAFE_CONFIG, *self.hardening(), "-C", str(self.path), *args]

    def hardening_pairs(self) -> list[tuple[str, str]]:
        """Neutralize programs that the *repository's* config (not the user's) would run.

        A foreign `.git/config` (e.g. an unpacked archive with .git) can define `filter.X.clean`,
        `diff.X.textconv/command` etc. – git would run them even when reading (`status`,
        `log -p`). So we override them with an empty value for every call. The user's global
        config (e.g. git-lfs) is left alone, it is trusted.
        """
        if self._hardening is None:
            pairs: list[tuple[str, str]] = []
            try:
                proc = run_process(
                    [
                        "git",
                        "-C",
                        str(self.path),
                        "config",
                        "--local",
                        "--includes",
                        "--name-only",
                        "--get-regexp",
                        _HARDEN_REGEX,
                    ],
                    timeout=self.timeout,
                    env=git_env(),
                )
                names = proc.stdout.decode("utf-8", "replace").split()
            except (subprocess.TimeoutExpired, FileNotFoundError, NotADirectoryError):
                names = []
            safe = {
                "textconv": "cat",
                "command": "true",
                "driver": "false",
                "sshcommand": "ssh",
                "editor": "true",
                "pager": "cat",
                "sslverify": "true",
                "followredirects": "false",
                # proxy and alternaterefscommand → "" (no proxy, no command)
            }
            helpers = False
            for name in sorted(set(names)):
                low = name.lower()
                if low.startswith("credential."):
                    helpers = True  # handled by the shared reset below
                    continue
                if not _SAFE_KEY.fullmatch(name):
                    continue
                pairs.append((name, safe.get(low.rsplit(".", 1)[-1], "")))
                if low.startswith("filter.") and low.endswith((".clean", ".smudge", ".process")):
                    pairs.append((name.rsplit(".", 1)[0] + ".required", "false"))
            if helpers:
                # An empty value clears git's helper list (including per-URL helpers from the
                # local config); the user's helpers are then added back in their original order.
                pairs.append(("credential.helper", ""))
                pairs.extend(user_credential_helpers())
            self._hardening = pairs
        return self._hardening

    def hardening(self) -> list[str]:
        out: list[str] = []
        for key, value in self.hardening_pairs():
            out += ["-c", f"{key}={value}"]
        return out

    def hardening_env(self) -> dict[str, str]:
        """Same as `hardening()`, but via GIT_CONFIG_* (for external tools, e.g. gitleaks)."""
        pairs = [
            *self.hardening_pairs(),
            ("core.fsmonitor", "false"),
            ("diff.external", ""),
            ("core.pager", "cat"),
            ("core.hooksPath", "/dev/null"),
        ]
        env = {"GIT_CONFIG_COUNT": str(len(pairs))}
        for i, (key, value) in enumerate(pairs):
            env[f"GIT_CONFIG_KEY_{i}"] = key
            env[f"GIT_CONFIG_VALUE_{i}"] = value
        return env

    def run_bytes(
        self,
        *args: str,
        timeout: float | None = None,
        check: bool = True,
        input: bytes | None = None,
        env: Mapping[str, str] | None = None,
    ) -> subprocess.CompletedProcess[bytes]:
        limit = self.timeout if timeout is None else timeout
        try:
            proc = run_process(self._cmd(args), input=input, timeout=limit, env=git_env(env))
        except subprocess.TimeoutExpired as exc:
            raise GitTimeout(args, limit) from exc
        except FileNotFoundError as exc:
            raise GitNotFound() from exc
        if check and proc.returncode != 0:
            raise GitError(args, proc.returncode, proc.stderr.decode("utf-8", "replace"))
        return proc

    def run(
        self,
        *args: str,
        timeout: float | None = None,
        check: bool = True,
        input: str | None = None,
        env: Mapping[str, str] | None = None,
    ) -> str:
        proc = self.run_bytes(
            *args,
            timeout=timeout,
            check=check,
            input=input.encode() if input is not None else None,
            env=env,
        )
        return proc.stdout.decode("utf-8", "replace")

    def ok(self, *args: str, timeout: float | None = None) -> bool:
        try:
            return self.run_bytes(*args, timeout=timeout, check=False).returncode == 0
        except GitTimeout:
            return False

    def stream_lines(self, *args: str, timeout: float | None = None) -> Iterator[str]:
        """Stream stdout line by line. On timeout stops the process and raises GitTimeout.

        The caller may catch GitTimeout and work with the lines read so far.
        """
        limit = self.timeout if timeout is None else timeout
        if _ABORTED.is_set():
            raise GitAborted(args)
        try:
            proc = subprocess.Popen(
                self._cmd(args),
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                stdin=subprocess.DEVNULL,
                env=git_env(),
                start_new_session=True,
            )
        except FileNotFoundError as exc:
            raise GitNotFound() from exc
        _track(proc)
        timed_out = threading.Event()

        def _kill() -> None:
            timed_out.set()
            _signal(proc, kill=True)

        timer = threading.Timer(limit, _kill)
        timer.daemon = True
        timer.start()
        if proc.stdout is None or proc.stderr is None:  # pragma: no cover - PIPE is always set
            raise GitError(args, -1, "the output pipe is missing")
        try:
            for raw in proc.stdout:
                if timed_out.is_set():
                    break
                yield raw.decode("utf-8", "replace").rstrip("\n")
            stderr = proc.stderr.read().decode("utf-8", "replace")
            proc.wait()
        finally:
            timer.cancel()
            _untrack(proc)
            if proc.poll() is None:
                _signal(proc, kill=True)
                proc.wait()
            proc.stdout.close()
            proc.stderr.close()
        if _ABORTED.is_set():
            raise GitAborted(args)
        if timed_out.is_set():
            raise GitTimeout(args, limit)
        if proc.returncode != 0:
            raise GitError(args, proc.returncode, stderr)

    # ------------------------------------------------------------------ queries
    def is_repo(self) -> bool:
        return self.ok("rev-parse", "--git-dir")

    def toplevel(self) -> Path | None:
        out = self.run("rev-parse", "--show-toplevel", check=False).strip()
        return Path(out) if out else None

    def worktree_is_path(self) -> bool:
        """The working tree really is `self.path` (a foreign `core.worktree` can redirect it elsewhere)."""
        top = self.toplevel()
        return top is not None and top.resolve() == self.path.resolve()

    def git_dir(self) -> Path:
        out = self.run("rev-parse", "--absolute-git-dir").strip()
        return Path(out)

    def common_dir(self) -> Path:
        out = self.run("rev-parse", "--path-format=absolute", "--git-common-dir").strip()
        return Path(out)

    def hooks_dir(self) -> Path:
        """The repo's default hooks folder (`.git/hooks`), regardless of `core.hooksPath`."""
        return self.common_dir() / "hooks"

    def user_hooks_path(self) -> str | None:
        """`core.hooksPath` as the user's own `git push` will see it (global and local).

        Only reads the config; repo-doctor never runs hooks itself (`core.hooksPath=/dev/null`
        applies only to its own git calls).
        """
        try:
            proc = subprocess.run(
                ["git", "-C", str(self.path), "config", "--get", "core.hooksPath"],
                capture_output=True,
                timeout=self.timeout,
                env=git_env(),
                check=False,
                stdin=subprocess.DEVNULL,
            )
        except (subprocess.TimeoutExpired, OSError):
            return None
        value = proc.stdout.decode("utf-8", "replace").strip()
        return value or None

    def is_bare(self) -> bool:
        return self.run("rev-parse", "--is-bare-repository", check=False).strip() == "true"

    def head_sha(self) -> str | None:
        proc = self.run_bytes("rev-parse", "--verify", "--quiet", "HEAD^{commit}", check=False)
        out = proc.stdout.decode().strip()
        return out or None

    def current_branch(self) -> str | None:
        """Name of the current branch, `None` on detached HEAD."""
        proc = self.run_bytes("symbolic-ref", "--quiet", "--short", "HEAD", check=False)
        if proc.returncode != 0:
            return None
        return proc.stdout.decode().strip() or None

    def is_detached(self) -> bool:
        return self.current_branch() is None and self.head_sha() is not None

    def dubious_ownership(self) -> bool:
        """Did git refuse the repo because of `safe.directory` (owned by another user)?

        repo-doctor never sets `safe.directory` nor overrides it with `-c`."""
        # without hardening: it would read the local config with another git call, and
        # `rev-parse --git-dir` runs no program from the repo's config
        try:
            proc = run_process(
                [
                    "git",
                    "--no-pager",
                    *_SAFE_CONFIG,
                    "-C",
                    str(self.path),
                    "rev-parse",
                    "--git-dir",
                ],
                timeout=self.timeout,
                env=git_env(),
            )
        except subprocess.TimeoutExpired as exc:
            raise GitTimeout(["rev-parse"], self.timeout) from exc
        except FileNotFoundError as exc:
            raise GitNotFound() from exc
        return proc.returncode != 0 and DUBIOUS_OWNERSHIP in proc.stderr.decode("utf-8", "replace")

    def remotes(self) -> dict[str, str]:
        out = self.run("config", "--get-regexp", r"^remote\..*\.url$", check=False)
        result: dict[str, str] = {}
        for line in out.splitlines():
            key, _, url = line.partition(" ")
            name = key[len("remote.") : -len(".url")]
            result.setdefault(name, url.strip())
        return result

    def local_config(self) -> list[tuple[str, str | None]]:
        """All options from the repo's local config (`.git/config` including `include`).

        Read only; values are never executed. Key names are as git returns them (lowercase
        section). An option written without `=` (`[http] sslVerify`) has the value `None` – git
        treats it as true, whereas an empty value (`sslVerify =`) is false."""
        out = self.run("config", "--local", "--includes", "--list", "-z", check=False)
        pairs: list[tuple[str, str | None]] = []
        for entry in out.split("\0"):
            if not entry:
                continue
            key, sep, value = entry.partition("\n")
            pairs.append((key, value if sep else None))
        return pairs

    def config_get(self, key: str) -> str | None:
        out = self.run("config", "--get", "--end-of-options", key, check=False).strip()
        return out or None

    def status(self) -> StatusSummary:
        out = self.run_bytes("status", "--porcelain=v1", "-z", "--untracked-files=normal").stdout
        staged = modified = untracked = conflicted = 0
        paths: list[str] = []
        entries = out.decode("utf-8", "replace").split("\0")
        i = 0
        while i < len(entries):
            entry = entries[i]
            i += 1
            if len(entry) < 4:
                continue
            x, y, path = entry[0], entry[1], entry[3:]
            paths.append(path)
            if x in "RC":  # a rename is followed by the original path
                i += 1
            if x == "?" and y == "?":
                untracked += 1
            elif "U" in (x, y) or (x, y) in {("A", "A"), ("D", "D")}:
                conflicted += 1
            else:
                if x not in " ?!":
                    staged += 1
                if y not in " ?!":
                    modified += 1
        return StatusSummary(staged, modified, untracked, conflicted, tuple(paths))

    def branches(self) -> list[BranchInfo]:
        fmt = "%(refname:short)%00%(objectname)%00%(committerdate:unix)%00%(upstream:short)%00%(upstream:track,nobracket)"
        out = self.run("for-each-ref", f"--format={fmt}", "refs/heads", check=False)
        result: list[BranchInfo] = []
        for line in out.splitlines():
            parts = line.split("\0")
            if len(parts) < 5:
                continue
            name, sha, ts, upstream, track = parts[:5]
            ahead = behind = 0
            gone = track.strip() == "gone"
            for piece in track.split(","):
                piece = piece.strip()
                if piece.startswith("ahead "):
                    ahead = int(piece[6:])
                elif piece.startswith("behind "):
                    behind = int(piece[7:])
            result.append(
                BranchInfo(
                    name=name,
                    sha=sha,
                    committer_ts=int(ts or 0),
                    upstream=upstream or None,
                    ahead=ahead,
                    behind=behind,
                    upstream_gone=gone,
                )
            )
        return result

    def ref_exists(self, ref: str) -> bool:
        return self.ok("rev-parse", "--verify", "--quiet", "--end-of-options", f"{ref}^{{commit}}")

    def remote_head(self, remote: str = "origin") -> str | None:
        """The remote's default branch from `refs/remotes/<remote>/HEAD` (no network request)."""
        proc = self.run_bytes(
            "symbolic-ref", "--quiet", "--short", f"refs/remotes/{remote}/HEAD", check=False
        )
        out = proc.stdout.decode().strip()
        if proc.returncode != 0 or not out:
            return None
        return out.split("/", 1)[1] if "/" in out else out

    def default_branch(self) -> str | None:
        """Heuristic: origin/HEAD → main → master → current branch."""
        names = {b.name for b in self.branches()}
        for remote in self.remotes():
            head = self.remote_head(remote)
            if head:
                return head
        for candidate in ("main", "master", "trunk", "develop"):
            if candidate in names:
                return candidate
        return self.current_branch()

    def count_not_on_remotes(self, ref: str) -> int:
        out = self.run(
            "rev-list",
            "--count",
            "--not",
            "--remotes",
            "--not",
            "--end-of-options",
            ref,
            check=False,
        )
        try:
            return int(out.strip() or 0)
        except ValueError:
            return 0

    def ahead_behind(self, left: str, right: str) -> tuple[int, int]:
        """(commits only in left, commits only in right)."""
        out = self.run(
            "rev-list",
            "--left-right",
            "--count",
            "--end-of-options",
            f"{left}...{right}",
            check=False,
        ).split()
        if len(out) != 2:
            return (0, 0)
        return int(out[0]), int(out[1])

    def tracking(self) -> tuple[str, int, int] | None:
        """Current branch vs. its tracked branch (`@{u}`): (upstream, ahead, behind).

        The single source of the "ahead / behind" state for the scan, Sync, CLI and reports
        (#285). Measured against the remote-tracking ref from the last fetch (no network) and
        against the remote set for the branch (`branch.<name>.remote`), not against all remotes.
        None = detached HEAD or a branch without an existing tracked branch."""
        if self.current_branch() is None:
            return None
        up = self.run("rev-parse", "--abbrev-ref", "--symbolic-full-name", "@{u}", check=False)
        if not up.strip() or not self.ok("rev-parse", "--verify", "--quiet", "@{u}^{commit}"):
            return None
        counts = self.run("rev-list", "--left-right", "--count", "HEAD...@{u}", check=False)
        parts = counts.split()
        if len(parts) != 2 or not all(p.isdigit() for p in parts):
            return None
        return up.strip(), int(parts[0]), int(parts[1])

    def unpushed_total(self) -> int:
        """Unpushed commits in all local branches (value of `RepoState.unpushed`).

        A branch with a tracked branch: commits ahead of it; without one (or when it disappeared
        from the remote): commits that are on no remote. Without a remote 0 (handled by
        `no-remote`)."""
        if not self.remotes():
            return 0
        return sum(
            b.ahead if b.upstream and not b.upstream_gone else self.count_not_on_remotes(b.name)
            for b in self.branches()
        )

    def merged_branches(self, target: str) -> list[str]:
        out = self.run(
            "for-each-ref",
            "--format=%(refname:short)",
            f"--merged={target}",
            "refs/heads",
            check=False,
        )
        return [line.strip() for line in out.splitlines() if line.strip()]

    def stashes(self) -> list[StashInfo]:
        out = self.run("stash", "list", "--format=%gd%x00%ct%x00%gs", check=False)
        result = []
        for line in out.splitlines():
            parts = line.split("\0")
            if len(parts) == 3:
                result.append(StashInfo(parts[0], int(parts[1] or 0), parts[2]))
        return result

    def root_commit(self) -> str | None:
        out = self.run("rev-list", "--max-parents=0", "HEAD", "--", check=False).split()
        return out[-1] if out else None

    def last_commit_ts(self) -> int | None:
        out = self.run("log", "-1", "--format=%ct", "--branches", check=False).strip()
        return int(out) if out.isdigit() else None

    def commit_timestamps(self, since_ts: int) -> list[int]:
        out = self.run("log", "--branches", f"--since={since_ts}", "--format=%ct", check=False)
        return [int(x) for x in out.split() if x.isdigit()]

    def commit_count(self) -> int:
        out = self.run("rev-list", "--count", "--all", check=False).strip()
        return int(out) if out.isdigit() else 0

    def first_commit_ts(self) -> int | None:
        """Time of HEAD's oldest root commit (repo age)."""
        out = self.run("log", "--max-parents=0", "--format=%ct", "HEAD", "--", check=False)
        stamps = [int(x) for x in out.split() if x.isdigit()]
        return min(stamps) if stamps else None

    def commit_count_since(self, since_ts: int) -> int:
        out = self.run(
            "rev-list", "--count", f"--since={since_ts}", "--branches", "--", check=False
        ).strip()
        return int(out) if out.isdigit() else 0

    def authors(self) -> list[tuple[str, int]]:
        """People who authored HEAD's commits (without merges), by commit count descending.

        Names only, no e-mails. Without bots, and one person under several names and addresses
        merged into one entry (`.mailmap`, same address, name, login from noreply), see
        `identity.merge_people`."""
        out = self.run("log", "--no-merges", "--format=%aN%x00%aE", "HEAD", "--", check=False)
        rows = []
        for line in out.splitlines():
            name, sep, email = line.partition("\0")
            if sep:
                rows.append((name, email))
        return merge_people(rows)

    def last_tag(self) -> tuple[str, int | None] | None:
        """Nearest tag reachable from HEAD and the time of its commit."""
        name = self.run("describe", "--tags", "--abbrev=0", "HEAD", check=False).strip()
        if not name or "\n" in name:
            return None
        ts = self.run(
            "log", "-1", "--format=%ct", "--end-of-options", f"refs/tags/{name}", "--", check=False
        ).strip()
        return name, int(ts) if ts.isdigit() else None

    def objects_bytes(self) -> int | None:
        """Size of objects in .git (loose + packs) according to `git count-objects -v`."""
        out = self.run("count-objects", "-v", check=False)
        values: dict[str, int] = {}
        for line in out.splitlines():
            key, _, value = line.partition(":")
            if value.strip().isdigit():
                values[key.strip()] = int(value.strip())
        if "size" not in values and "size-pack" not in values:
            return None
        return (values.get("size", 0) + values.get("size-pack", 0)) * 1024

    def ls_files(self, *, untracked: bool = False) -> list[str]:
        args = ["ls-files", "-z", "--cached"]
        if untracked:
            args += ["--others", "--exclude-standard"]
        out = self.run_bytes(*args, check=False).stdout.decode("utf-8", "replace")
        return sorted({p for p in out.split("\0") if p})

    def ls_files_stage(self) -> list[IndexEntry]:
        """Tracked entries with their mode (symlinks and submodules are recognized by the mode)."""
        proc = self.run_bytes("ls-files", "-s", "-z", check=False)
        result = []
        for item in proc.stdout.decode("utf-8", "replace").split("\0"):
            meta, _sep, path = item.partition("\t")
            parts = meta.split()
            if len(parts) == 3 and path and parts[2] == "0":
                result.append(IndexEntry(path=path, mode=parts[0], sha=parts[1]))
        return result

    def ls_files_eol(self) -> list[EolInfo]:
        """Line endings in tracked files according to the index (`git ls-files --eol`)."""
        proc = self.run_bytes("ls-files", "--eol", "-z", check=False)
        result = []
        for item in proc.stdout.decode("utf-8", "replace").split("\0"):
            meta, _sep, path = item.partition("\t")
            parts = meta.split()
            if len(parts) >= 2 and parts[0].startswith("i/") and path:
                attr = parts[2].removeprefix("attr/") if len(parts) > 2 else ""
                result.append(EolInfo(path=path, index=parts[0][2:], attr=attr))
        return result

    def ls_tree_sizes(self, ref: str = "HEAD") -> list[TreeEntry]:
        proc = self.run_bytes("ls-tree", "-r", "-l", "-z", "--end-of-options", ref, check=False)
        if proc.returncode != 0:
            return []
        result = []
        for item in proc.stdout.decode("utf-8", "replace").split("\0"):
            if not item:
                continue
            meta, _, path = item.partition("\t")
            parts = meta.split()
            if len(parts) != 4 or parts[1] != "blob" or not parts[3].isdigit():
                continue
            result.append(TreeEntry(path=path, size=int(parts[3]), sha=parts[2]))
        return result

    def check_ignore(
        self,
        paths: Sequence[str],
        *,
        repo_rules_only: bool = True,
        extra_excludes: Path | None = None,
    ) -> set[str]:
        """Which of `paths` are ignored (by the repo's rules, regardless of the index).

        `extra_excludes` = a file with extra rules (instead of core.excludesFile), e.g. a
        `.gitignore` from another commit – to predict what will be ignored after a fast-forward."""
        if not paths:
            return set()
        args = ["check-ignore", "--no-index", "--stdin", "-z"]
        env = {
            "GIT_CONFIG_COUNT": "1",
            "GIT_CONFIG_KEY_0": "core.excludesFile",
            "GIT_CONFIG_VALUE_0": str(extra_excludes) if extra_excludes else "",
        }
        proc = self.run_bytes(
            *args,
            input="\0".join(paths).encode() + b"\0",
            check=False,
            env=env if repo_rules_only or extra_excludes else None,
        )
        return {p for p in proc.stdout.decode("utf-8", "replace").split("\0") if p}

    def check_attr(self, attr: str, paths: Sequence[str]) -> dict[str, str]:
        if not paths:
            return {}
        proc = self.run_bytes(
            "check-attr",
            "-z",
            "--stdin",
            attr,
            input="\0".join(paths).encode() + b"\0",
            check=False,
        )
        parts = proc.stdout.decode("utf-8", "replace").split("\0")
        result: dict[str, str] = {}
        for i in range(0, len(parts) - 2, 3):
            result[parts[i]] = parts[i + 2]
        return result

    def show_file(self, ref: str, path: str) -> bytes | None:
        proc = self.run_bytes("cat-file", "blob", f"{ref}:{path}", check=False)
        return proc.stdout if proc.returncode == 0 else None

    def tree_modes(self, ref: str, paths: Sequence[str]) -> dict[str, str]:
        """Mode of the `paths` entries in `ref` (`100644`, `100755`, `120000` symlink, `040000`
        folder, `160000` submodule); a path not in `ref` is missing from the result."""
        if not paths:
            return {}
        proc = self.run_bytes(
            "ls-tree",
            "-z",
            "--full-tree",
            "--end-of-options",
            ref,
            "--",
            *paths,
            check=False,
            env={"GIT_LITERAL_PATHSPECS": "1"},
        )
        result: dict[str, str] = {}
        for item in proc.stdout.decode("utf-8", "replace").split("\0"):
            meta, _sep, path = item.partition("\t")
            parts = meta.split()
            if len(parts) == 3 and path:
                result[path] = parts[0]
        return result

    # ------------------------------------------------------------------ write operations (fixes only)
    def check_branch_name(self, name: str) -> bool:
        return self.ok("check-ref-format", "--branch", name) and not name.startswith("-")

    def hash_object(self, content: bytes) -> str:
        return self.run_bytes("hash-object", "-w", "--stdin", input=content).stdout.decode().strip()

    def create_branch(self, name: str, commit: str) -> None:
        if not self.check_branch_name(name):
            raise GitError(["branch", name], 1, "invalid branch name")
        # `git branch` without --force never overwrites an existing branch.
        self.run("branch", "--no-track", "--end-of-options", name, commit)

    def temp_index(self) -> TempIndex:
        return TempIndex(self)

    # ------------------------------------------------------------------ sending fixes (publish)
    def rev_parse(self, ref: str) -> str | None:
        out = self.run(
            "rev-parse", "--verify", "--quiet", "--end-of-options", f"{ref}^{{commit}}", check=False
        ).strip()
        return out or None

    def is_ancestor(self, ancestor: str, descendant: str) -> bool:
        return self.ok("merge-base", "--is-ancestor", "--end-of-options", ancestor, descendant)

    def log_commits(self, *revs: str) -> list[tuple[str, str, str]]:
        """(sha, subject, body) of commits in the range `revs` (oldest first)."""
        out = self.run(
            "log", "--reverse", "--format=%H%x00%s%x00%b%x1e", *revs, "--", check=False
        )  # fmt: skip
        commits = []
        for record in out.split("\x1e"):
            parts = record.strip("\n").split("\0")
            if len(parts) == 3 and parts[0]:
                commits.append((parts[0], parts[1], parts[2].strip()))
        return commits

    def commits_not_on_remotes(self, ref: str) -> list[tuple[str, str, str]]:
        """Commits from `ref` that are on no remote (same range as for pre-push)."""
        return self.log_commits(ref, "--not", "--remotes")

    def worktree_branches(self) -> dict[str, Path]:
        """Branch → the working tree it is currently checked out in (including the main one)."""
        out = self.run("worktree", "list", "--porcelain", check=False)
        result: dict[str, Path] = {}
        current: Path | None = None
        for line in out.splitlines():
            if line.startswith("worktree "):
                current = Path(line[len("worktree ") :])
            elif line.startswith("branch refs/heads/") and current is not None:
                result[line[len("branch refs/heads/") :]] = current
        return result

    def push_urls(self, remote: str) -> list[str]:
        """Actual URLs `git push` sends to for the remote (after `pushurl` and `insteadOf` rewrites)."""
        out = self.run("remote", "get-url", "--push", "--all", "--", remote, check=False)
        return [u.strip() for u in out.splitlines() if u.strip()]

    def push_branch(self, remote: str, branch: str, timeout: float = 120.0) -> None:
        """Push one local branch under the same name. Never force, tags or other refs.

        Hooks are disabled (`core.hooksPath`), repo-doctor checks for secrets itself before the
        call. git refuses a non-fast-forward; `--receive-pack` overrides `remote.*.receivepack`.
        """
        if remote.startswith("-") or remote not in self.remotes():
            raise GitError(["push", remote], 1, "unknown remote")
        if not self.check_branch_name(branch):
            raise GitError(["push", branch], 1, "invalid branch name")
        opts, env = network_options(self.push_urls(remote))
        ref = f"refs/heads/{branch}"
        self.run(
            *opts,
            "push",
            "--porcelain",
            "--no-verify",
            "--no-follow-tags",
            "--no-recurse-submodules",
            "--receive-pack=git-receive-pack",
            "--",
            remote,
            f"{ref}:{ref}",
            timeout=timeout,
            env=env or None,
        )

    def move_branch(self, branch: str, new: str, old: str) -> None:
        """Move a local branch from `old` to `new` only if it still points to `old` (no working tree)."""
        if not self.check_branch_name(branch):
            raise GitError(["update-ref", branch], 1, "invalid branch name")
        self.run("update-ref", "-m", "repo-doctor: fast-forward", f"refs/heads/{branch}", new, old)

    # ------------------------------------------------------------------ network (only on explicit request)
    def fetch_urls(self) -> list[str]:
        """Actual URLs `git fetch` may connect to (after `insteadOf` rewrites).

        Takes all remotes and `branch.*.remote` given directly as a URL – fetch without an
        argument fetches from the current branch's remote, but when unsure we evaluate everything.
        """
        targets = set(self.remotes()) | {"origin"}  # fetch without a remote goes to origin
        # legacy remote definitions in .git/remotes/<name> and .git/branches/<name> (git still reads them)
        try:
            common = self.common_dir()
            for legacy in ("remotes", "branches"):
                folder = common / legacy
                if folder.is_dir() and not folder.is_symlink():
                    targets.update(f.name for f in folder.iterdir() if f.is_file())
        except (GitError, OSError):
            pass
        out = self.run("config", "--get-regexp", r"^branch\..*\.remote$", check=False)
        for line in out.splitlines():
            _, _, value = line.partition(" ")
            if value.strip():
                targets.add(value.strip())
        urls: set[str] = set()
        for target in sorted(targets):
            if target.startswith("-"):
                continue
            raw = [target]
            if target in self.remotes():
                raw = [
                    u.strip()
                    for u in self.run(
                        "config",
                        "--get-all",
                        "--end-of-options",
                        f"remote.{target}.url",
                        check=False,
                    ).splitlines()
                    if u.strip()
                ]
            for value in raw:
                # `ls-remote --get-url` applies url.*.insteadOf rewrites (also from the local config)
                # and for a remote name also reads .git/remotes and .git/branches
                got = self.run("ls-remote", "--get-url", "--", value, check=False).strip()
                if target == "origin" and target not in self.remotes() and got == "origin":
                    continue  # no origin exists
                urls.add(got or value)
        return sorted(urls)

    def fetch(self, timeout: float = 120.0) -> None:
        opts, env = network_options(self.fetch_urls())
        self.run(
            *opts,
            "fetch",
            "--quiet",
            "--no-write-fetch-head",
            "--no-prune",
            "--no-recurse-submodules",  # submodules have their own (unhardened) config
            UPLOAD_PACK,
            timeout=timeout,
            env=env or None,
        )

    def fetch_exact(self, remote: str = "origin", timeout: float = 120.0) -> None:
        """Make branches and tags of `remote` match it exactly (only for repo-doctor's own copies).

        Branches and tags deleted there are removed, rewritten branches and moved tags are
        overwritten – after a history rewrite on the hosting no old commit stays reachable."""
        if remote.startswith("-") or remote not in self.remotes():
            raise GitError(["fetch"], 1, f"no remote {remote}")
        opts, env = network_options(self.fetch_urls())
        self.run(
            *opts,
            "fetch",
            "--quiet",
            "--no-write-fetch-head",
            "--prune",
            "--no-tags",  # tags come only from the explicit refspec below (pruned with it)
            "--no-recurse-submodules",
            UPLOAD_PACK,
            "--",
            remote,
            f"+refs/heads/*:refs/remotes/{remote}/*",
            "+refs/tags/*:refs/tags/*",
            timeout=timeout,
            env=env or None,
        )

    @staticmethod
    def _run_detached(
        args: list[str],
        label: list[str],
        timeout: float,
        cwd: Path | None = None,
        url: str | None = None,
        env: Mapping[str, str] | None = None,
    ) -> None:
        """A command outside a specific repo (clone, ls-remote) with the same safe environment."""
        opts, extra = network_options([url]) if url else ([], {})
        try:
            proc = run_process(
                ["git", "--no-pager", *_SAFE_CONFIG, *opts, *args],
                timeout=timeout,
                env=git_env({**(env or {}), **extra}),
                cwd=cwd,
            )
        except subprocess.TimeoutExpired as exc:
            raise GitTimeout(label[:1], timeout) from exc
        except FileNotFoundError as exc:
            raise GitNotFound() from exc
        if proc.returncode != 0:
            raise GitError(label, proc.returncode, proc.stderr.decode("utf-8", "replace"))

    @staticmethod
    def clone(
        url: str, dest: Path, timeout: float = 600.0, env: Mapping[str, str] | None = None
    ) -> None:
        """`git clone` into a non-existent path. Never overwrites an existing target."""
        if dest.exists():
            raise FileExistsError(
                f"destination {dest} already exists, the clone would overwrite it"
            )
        if url.startswith("-"):
            raise GitError(["clone"], 1, "invalid URL")
        dest.parent.mkdir(parents=True, exist_ok=True)
        Git._run_detached(
            ["clone", "--quiet", UPLOAD_PACK, "--", url, str(dest)],
            ["clone", url],
            timeout,
            url=url,
            env=env,
        )

    @staticmethod
    def ls_remote(url: str, timeout: float = 20.0) -> None:
        """`git ls-remote --heads` – read only, used as an SSH connection test."""
        if url.startswith("-"):
            raise GitError(["ls-remote"], 1, "invalid URL")
        Git._run_detached(
            ["ls-remote", "--heads", UPLOAD_PACK, "--", url],
            ["ls-remote", url],
            timeout,
            cwd=Path.home(),
            url=url,
        )


class TempIndex:
    """Temporary index for building commits without touching the working tree or the current branch."""

    def __init__(self, git: Git) -> None:
        self.git = git
        self._dir = tempfile.TemporaryDirectory(prefix="repo-doctor-idx-")
        self.env = {"GIT_INDEX_FILE": str(Path(self._dir.name) / "index")}

    def __enter__(self) -> TempIndex:
        return self

    def __exit__(self, *exc: object) -> None:
        self._dir.cleanup()

    def _run(self, *args: str, input: bytes | None = None) -> str:
        return self.git.run_bytes(*args, input=input, env=self.env).stdout.decode().strip()

    def read_tree(self, commit: str) -> None:
        self._run("read-tree", "--end-of-options", commit)

    def add_blob(self, path: str, sha: str, mode: str = "100644") -> None:
        self._run("update-index", "--add", "--cacheinfo", f"{mode},{sha},{path}")

    def remove(self, path: str) -> None:
        self._run("update-index", "--force-remove", "--", path)

    def remove_many(self, paths: list[str]) -> None:
        """Remove many paths in one process (e.g. thousands of files from `node_modules`)."""
        if paths:
            data = b"".join(p.encode() + b"\0" for p in paths)
            self._run("update-index", "--force-remove", "-z", "--stdin", input=data)

    def write_tree(self) -> str:
        return self._run("write-tree")

    def commit_tree(self, tree: str, parent: str, message: str) -> str:
        return self._run(
            "commit-tree", "--no-gpg-sign", tree, "-p", parent, "-F", "-", input=message.encode()
        )
