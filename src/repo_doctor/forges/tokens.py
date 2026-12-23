"""Token sources: environment variable, command (token_cmd), system keyring or a file with mode 600.

The token is never stored in config.toml, never logged, and the output of `token_cmd` is never
passed on (not even into error messages).
"""

from __future__ import annotations

import contextlib
import os
import shlex
import signal
import subprocess
from collections.abc import Callable
from pathlib import Path
from typing import TYPE_CHECKING, Protocol

from repo_doctor import paths
from repo_doctor.masking import Token

KEYRING_SERVICE = "repo-doctor"

if TYPE_CHECKING:
    from repo_doctor.config import ForgeConfig


class TokenError(Exception):
    """The token cannot be obtained. The message never contains the token value or the command output."""


def _kill_group(proc: subprocess.Popen[str]) -> None:
    with contextlib.suppress(ProcessLookupError, PermissionError):
        os.killpg(proc.pid, signal.SIGKILL)
    with contextlib.suppress(subprocess.TimeoutExpired):
        proc.communicate(timeout=2)
    if proc.stdout is not None:
        proc.stdout.close()


def _run_cmd(cmd: str, timeout: float) -> str:
    try:
        args = shlex.split(cmd)
    except ValueError as err:
        raise TokenError(f"token_cmd cannot be parsed: {err}") from None
    if not args:
        raise TokenError("token_cmd is empty")
    try:
        # own process group: on timeout we also kill children that would keep the pipe open
        proc = subprocess.Popen(
            args,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            stdin=subprocess.DEVNULL,
            text=True,
            start_new_session=True,
        )
    except FileNotFoundError:
        raise TokenError(f"token_cmd: program {args[0]!r} was not found") from None
    try:
        stdout, _stderr = proc.communicate(timeout=timeout)
    except subprocess.TimeoutExpired:
        _kill_group(proc)
        raise TokenError(f"token_cmd did not finish within {timeout:g} s") from None
    if proc.returncode != 0:
        raise TokenError(
            f"token_cmd exited with code {proc.returncode} (output is not shown for security reasons)"
        )
    for line in stdout.splitlines():
        if line.strip():
            return line.strip()
    raise TokenError("token_cmd returned no output")


def _keyring_get(name: str) -> str | None:
    import keyring
    from keyring.errors import KeyringError

    try:
        value: str | None = keyring.get_password(KEYRING_SERVICE, name)
    except KeyringError as err:
        raise TokenError(f"the keyring is not available: {type(err).__name__}") from None
    except Exception as err:  # keyring backends raise various exceptions
        raise TokenError(f"the keyring is not available: {type(err).__name__}") from None
    return value


def store_in_keyring(name: str, value: str) -> None:
    import keyring

    try:
        keyring.set_password(KEYRING_SERVICE, name, value)
    except Exception as err:
        raise TokenError(
            f"the token cannot be stored in the keyring: {type(err).__name__}"
        ) from None


def delete_from_keyring(name: str) -> None:
    import keyring

    with contextlib.suppress(Exception):  # the token may not be in the keyring
        keyring.delete_password(KEYRING_SERVICE, name)


def token_file_path(name: str) -> Path:
    """Host token file: <config>/tokens/<name> (the host name is only [A-Za-z0-9_.-])."""
    return paths.config_dir() / "tokens" / name


def _file_get(name: str) -> str | None:
    path = token_file_path(name)
    try:
        mode = path.stat().st_mode
        if mode & 0o077:
            raise TokenError(f"the token file has too broad permissions (600 required): {path}")
        return path.read_text(encoding="utf-8").strip() or None
    except FileNotFoundError:
        return None
    except OSError as err:
        raise TokenError(f"the token file cannot be read: {type(err).__name__}") from None


def store_in_file(name: str, value: str) -> None:
    """Stores the token in a 600 file in a 700 directory (atomically, no window with wide permissions)."""
    path = token_file_path(name)
    tmp = path.with_name(f".{path.name}.tmp")
    try:
        paths.ensure_private_dir(path.parent)
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(value.strip() + "\n")
        tmp.replace(path)
    except OSError as err:
        with contextlib.suppress(OSError):
            tmp.unlink()
        raise TokenError(f"the token cannot be saved to a file: {type(err).__name__}") from None


def delete_token_file(name: str) -> None:
    with contextlib.suppress(OSError):  # the file may not exist
        token_file_path(name).unlink()


def store_forge_token(forge: ForgeConfig, value: str) -> str | None:
    """Stores the token according to the host's source. If the keyring is unavailable (a server
    without Secret Service), stores it in a file and switches the source to `file`. Returns a
    notice about the switch, otherwise None."""
    if forge.token_source == "file":
        store_in_file(forge.name, value)
        return None
    try:
        store_in_keyring(forge.name, value)
    except TokenError:
        store_in_file(forge.name, value)
        forge.token_source = "file"
        return f"Keyring unavailable – token saved to a file with 600 permissions ({token_file_path(forge.name)})."
    return None


class TokenConfig(Protocol):
    """Anything to do with setting up a token (host, ntfy)."""

    @property
    def name(self) -> str: ...
    @property
    def token_source(self) -> str | None: ...
    @property
    def token_env(self) -> str | None: ...
    @property
    def token_cmd(self) -> str | None: ...


def resolve_token(
    forge: TokenConfig,
    *,
    cmd_runner: Callable[[str, float], str] = _run_cmd,
    keyring_get: Callable[[str], str | None] = _keyring_get,
    file_get: Callable[[str], str | None] = _file_get,
    timeout: float = 15.0,
) -> Token | None:
    source = forge.token_source or "none"
    if source == "none":
        return None
    if source == "env":
        name = forge.token_env or ""
        value = os.environ.get(name, "").strip()
        if not value:
            raise TokenError(f"environment variable {name} is not set")
        return Token(value)
    if source == "cmd":
        return Token(cmd_runner(forge.token_cmd or "", timeout))
    if source == "file":
        from_file = file_get(forge.name)
        if not from_file:
            raise TokenError(f"the token file of hosting {forge.name} does not exist")
        return Token(from_file)
    stored = keyring_get(forge.name)
    if not stored:
        raise TokenError(f"there is no token for hosting {forge.name} in the keyring")
    return Token(stored.strip())
