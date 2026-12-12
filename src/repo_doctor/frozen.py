"""Prostředí sestavené aplikace (PyInstaller) pro podprocesy.

Zavaděč PyInstalleru před startem Pythonu nastaví `LD_LIBRARY_PATH` na složku s přibalenými
knihovnami (`_internal`) a původní hodnotu uloží do `LD_LIBRARY_PATH_ORIG`. Tu proměnnou by ale
zdědil každý podproces – `git`, `/bin/sh`, který git spouští pro credential helper a SSH, `ssh`,
`gitleaks`, `notify-send`… Ty se pak načtou s knihovnami sestavení místo systémových. Na systému
s novější knihovnou než v sestavení (bash 5.3 na Archu potřebuje readline 8.3, sestavení z
Ubuntu 22.04 nese 8.1) shell spadne a git nic nestáhne.

Proměnnou proto hned při startu vrátíme na původní hodnotu. Samotné aplikaci to neublíží: dynamický
linker si `LD_LIBRARY_PATH` přečte jen při startu procesu.
"""

from __future__ import annotations

import os
import sys
from collections.abc import MutableMapping

LIBRARY_PATH_VARS = ("LD_LIBRARY_PATH",)


def is_frozen() -> bool:
    """Běží sestavená aplikace (PyInstaller), ne Python z balíčku nebo venv."""
    return bool(getattr(sys, "frozen", False))


def restore_library_path(
    environ: MutableMapping[str, str] | None = None, *, frozen: bool | None = None
) -> None:
    """Vrátí knihovní cesty na hodnotu před spuštěním sestavené aplikace.

    Mimo sestavenou aplikaci nedělá nic – `LD_LIBRARY_PATH` tam nastavil uživatel.
    """
    if not (is_frozen() if frozen is None else frozen):
        return
    env = os.environ if environ is None else environ
    for var in LIBRARY_PATH_VARS:
        original = env.pop(f"{var}_ORIG", None)
        if original is None:
            env.pop(var, None)
        else:
            env[var] = original
