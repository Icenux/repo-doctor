"""Cesty podle XDG Base Directory (s fallbacky na ~/.config, ~/.cache, ~/.local/share)."""

from __future__ import annotations

import os
from pathlib import Path

APP_NAME = "repo-doctor"


def _xdg(var: str, fallback: str) -> Path:
    value = os.environ.get(var, "").strip()
    # Specifikace XDG: relativní cesty se ignorují.
    if value and os.path.isabs(value):
        return Path(value) / APP_NAME
    return Path.home() / fallback / APP_NAME


def config_dir() -> Path:
    return _xdg("XDG_CONFIG_HOME", ".config")


def cache_dir() -> Path:
    return _xdg("XDG_CACHE_HOME", ".cache")


def data_dir() -> Path:
    return _xdg("XDG_DATA_HOME", ".local/share")


def config_file() -> Path:
    return config_dir() / "config.toml"


def last_scan_file() -> Path:
    return cache_dir() / "last-scan.json"


def http_cache_dir() -> Path:
    return cache_dir() / "http"


def history_dir() -> Path:
    return data_dir() / "history"


def expand_path(raw: str) -> Path:
    """Rozbalí `~` a proměnné prostředí; výsledek není resolvovaný (symlinky zůstávají)."""
    return Path(os.path.expandvars(os.path.expanduser(raw)))


def expand_root(raw: str) -> Path:
    """Cesta sledované složky z konfigurace: jako `expand_path`, relativní je vůči domovu.

    Konfigurace nezávisí na adresáři, odkud se repo-doctor spustí (#144: `path = "projekty"`
    z jiného adresáře nenašla nic).
    """
    path = expand_path(raw)
    return path if path.is_absolute() else Path.home() / path


def absolute_root(raw: str) -> str:
    """Cesta zadaná uživatelem (formulář, argument) pro uložení do konfigurace: absolutní
    vůči aktuálnímu adresáři, domov zkrácený na `~`; `~` a proměnné zůstávají, jak byly."""
    value = raw.strip()
    if value != "/":
        value = value.rstrip("/")
    if expand_path(value).is_absolute():
        return value
    absolute = os.path.normpath(Path.cwd() / value)  # bez resolve: symlinky zůstávají
    home = str(Path.home())
    if absolute == home or absolute.startswith(home + "/"):
        return "~" + absolute[len(home) :]
    return absolute


def ensure_private_dir(path: Path) -> Path:
    """Vytvoří adresář s právy 0700 a případně je zpřísní (obsahuje data o privátních repech)."""
    path.mkdir(parents=True, exist_ok=True, mode=0o700)
    try:
        if path.stat().st_mode & 0o077:
            path.chmod(0o700)
    except OSError:
        pass
    return path
