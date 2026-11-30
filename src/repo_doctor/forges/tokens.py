"""Zdroje tokenů: proměnná prostředí, příkaz (token_cmd), systémová klíčenka nebo soubor s právy 600.

Token se nikdy neukládá do config.toml, neloguje a výstup `token_cmd` nikam nepropaguje
(ani do chybových hlášek).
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
from repo_doctor.i18n import _
from repo_doctor.masking import Token

KEYRING_SERVICE = "repo-doctor"

if TYPE_CHECKING:
    from repo_doctor.config import ForgeConfig


class TokenError(Exception):
    """Token nelze získat. Zpráva nikdy neobsahuje hodnotu tokenu ani výstup příkazu."""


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
        raise TokenError(_("token_cmd nejde rozparsovat: {err}").format(err=err)) from None
    if not args:
        raise TokenError(_("token_cmd je prázdný"))
    try:
        # vlastní skupina procesů: při timeoutu ukončíme i potomky, kteří by drželi rouru
        proc = subprocess.Popen(
            args,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            stdin=subprocess.DEVNULL,
            text=True,
            start_new_session=True,
        )
    except FileNotFoundError:
        raise TokenError(f"token_cmd: program {args[0]!r} nebyl nalezen") from None
    try:
        stdout, _stderr = proc.communicate(timeout=timeout)
    except subprocess.TimeoutExpired:
        _kill_group(proc)
        raise TokenError(_("token_cmd nedoběhl do {timeout:g} s").format(timeout=timeout)) from None
    if proc.returncode != 0:
        raise TokenError(
            _(
                "token_cmd skončil s kódem {returncode} (výstup se z bezpečnostních důvodů nezobrazuje)"
            ).format(returncode=proc.returncode)
        )
    for line in stdout.splitlines():
        if line.strip():
            return line.strip()
    raise TokenError(_("token_cmd nevrátil žádný výstup"))


def _keyring_get(name: str) -> str | None:
    import keyring
    from keyring.errors import KeyringError

    try:
        value: str | None = keyring.get_password(KEYRING_SERVICE, name)
    except KeyringError as err:
        raise TokenError(
            _("klíčenka není dostupná: {error}").format(error=type(err).__name__)
        ) from None
    except Exception as err:  # backendy keyringu hází různé výjimky
        raise TokenError(
            _("klíčenka není dostupná: {error}").format(error=type(err).__name__)
        ) from None
    return value


def store_in_keyring(name: str, value: str) -> None:
    import keyring

    try:
        keyring.set_password(KEYRING_SERVICE, name, value)
    except Exception as err:
        raise TokenError(
            _("token nelze uložit do klíčenky: {error}").format(error=type(err).__name__)
        ) from None


def delete_from_keyring(name: str) -> None:
    import keyring

    with contextlib.suppress(Exception):  # token v klíčence být nemusí
        keyring.delete_password(KEYRING_SERVICE, name)


def token_file_path(name: str) -> Path:
    """Soubor s tokenem hostingu: <config>/tokens/<název> (název hostingu je jen [A-Za-z0-9_.-])."""
    return paths.config_dir() / "tokens" / name


def _file_get(name: str) -> str | None:
    path = token_file_path(name)
    try:
        mode = path.stat().st_mode
        if mode & 0o077:
            raise TokenError(
                _("soubor s tokenem má příliš široká práva (potřeba 600): {path}").format(path=path)
            )
        return path.read_text(encoding="utf-8").strip() or None
    except FileNotFoundError:
        return None
    except OSError as err:
        raise TokenError(
            _("soubor s tokenem nejde přečíst: {error}").format(error=type(err).__name__)
        ) from None


def store_in_file(name: str, value: str) -> None:
    """Uloží token do souboru s právy 600 v adresáři 700 (atomicky, bez okna s širokými právy)."""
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
        raise TokenError(
            _("token nelze uložit do souboru: {error}").format(error=type(err).__name__)
        ) from None


def delete_token_file(name: str) -> None:
    with contextlib.suppress(OSError):  # soubor být nemusí
        token_file_path(name).unlink()


def store_forge_token(forge: ForgeConfig, value: str) -> str | None:
    """Uloží token podle zdroje hostingu. Nejde-li klíčenka (server bez Secret Service),
    uloží ho do souboru a zdroj přepne na `file`. Vrací upozornění o přepnutí, jinak None."""
    if forge.token_source == "file":
        store_in_file(forge.name, value)
        return None
    try:
        store_in_keyring(forge.name, value)
    except TokenError:
        store_in_file(forge.name, value)
        forge.token_source = "file"
        return _("Klíčenka není dostupná – token uložen do souboru s právy 600 ({path}).").format(
            path=token_file_path(forge.name)
        )
    return None


class TokenConfig(Protocol):
    """Cokoli s nastavením tokenu (hosting, ntfy)."""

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
            raise TokenError(_("proměnná prostředí {name} není nastavená").format(name=name))
        return Token(value)
    if source == "cmd":
        return Token(cmd_runner(forge.token_cmd or "", timeout))
    if source == "file":
        from_file = file_get(forge.name)
        if not from_file:
            raise TokenError(
                _("soubor s tokenem hostingu {name} neexistuje").format(name=forge.name)
            )
        return Token(from_file)
    stored = keyring_get(forge.name)
    if not stored:
        raise TokenError(_("v klíčence není token pro hosting {name}").format(name=forge.name))
    return Token(stored.strip())
