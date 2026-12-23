"""Environment of the built application (PyInstaller) for subprocesses.

Before Python starts, the PyInstaller bootloader sets `LD_LIBRARY_PATH` to the folder with the
bundled libraries (`_internal`) and saves the original value in `LD_LIBRARY_PATH_ORIG`. But every
subprocess would inherit that variable – `git`, the `/bin/sh` git runs for credential helpers and
SSH, `ssh`, `gitleaks`, `notify-send`… They would then load the bundled libraries instead of the
system ones. On a system with a newer library than the build (bash 5.3 on Arch needs readline 8.3,
a build from Ubuntu 22.04 ships 8.1) the shell crashes and git fetches nothing.

So we restore the variable to its original value right at startup. This does not hurt the
application itself: the dynamic linker reads `LD_LIBRARY_PATH` only when a process starts.
"""

from __future__ import annotations

import os
import sys
from collections.abc import MutableMapping

LIBRARY_PATH_VARS = ("LD_LIBRARY_PATH",)


def is_frozen() -> bool:
    """Whether the built application (PyInstaller) is running, not Python from a package or venv."""
    return bool(getattr(sys, "frozen", False))


def restore_library_path(
    environ: MutableMapping[str, str] | None = None, *, frozen: bool | None = None
) -> None:
    """Restore library paths to their values from before the built application started.

    Outside the built application it does nothing – there `LD_LIBRARY_PATH` was set by the user.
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
