"""Paths per the XDG Base Directory spec (with fallbacks to ~/.config, ~/.cache, ~/.local/share)."""

from __future__ import annotations

import os
from pathlib import Path

APP_NAME = "repo-doctor"


def _xdg(var: str, fallback: str) -> Path:
    value = os.environ.get(var, "").strip()
    # XDG specification: relative paths are ignored.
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
    """Expand `~` and environment variables; the result is not resolved (symlinks stay)."""
    return Path(os.path.expandvars(os.path.expanduser(raw)))


def expand_root(raw: str) -> Path:
    """Path of a watched folder from the config: like `expand_path`, relative to the home directory.

    The config does not depend on the directory repo-doctor is started from (#144: `path = "projects"`
    found nothing when started from another directory).
    """
    path = expand_path(raw)
    return path if path.is_absolute() else Path.home() / path


def absolute_root(raw: str) -> str:
    """Path entered by the user (form, argument) to be saved in the config: absolute relative
    to the current directory, home shortened to `~`; `~` and variables stay as they were."""
    value = raw.strip()
    if value != "/":
        value = value.rstrip("/")
    if expand_path(value).is_absolute():
        return value
    absolute = os.path.normpath(Path.cwd() / value)  # no resolve: symlinks stay
    home = str(Path.home())
    if absolute == home or absolute.startswith(home + "/"):
        return "~" + absolute[len(home) :]
    return absolute


def ensure_private_dir(path: Path) -> Path:
    """Create the directory with mode 0700 and tighten it if needed (it holds data about private repos)."""
    path.mkdir(parents=True, exist_ok=True, mode=0o700)
    try:
        if path.stat().st_mode & 0o077:
            path.chmod(0o700)
    except OSError:
        pass
    return path
