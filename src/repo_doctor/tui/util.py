"""Small helper functions for the TUI (formatting, system actions)."""

from __future__ import annotations

import os
import shlex
import shutil
import subprocess
from datetime import datetime
from pathlib import Path

from rich.style import Style
from rich.text import Text

from repo_doctor.models import RepoResult, RepoState


def relative_time(when: datetime | None, now: datetime) -> str:
    if when is None:
        return "no commit"
    seconds = (now - when).total_seconds()
    if seconds < 3600:
        return "just now"
    hours = int(seconds // 3600)
    if hours < 24:
        return f"{hours} h ago"
    days = int(seconds // 86400)
    if days == 1:
        return "yesterday"
    if days < 60:
        return f"{days} days ago"
    months = days // 30
    if months < 24:
        return f"{months} mo. ago"
    return f"{days // 365} years ago"


def short_age(when: datetime | None, now: datetime) -> str:
    """Short age of the last commit for the table: today, yesterday, 6 d ago, 3 wk ago…"""
    if when is None:
        return "no commit"
    days = int((now - when).total_seconds() // 86400)
    if days <= 0:
        return "today"
    if days == 1:
        return "yesterday"
    if days < 14:
        return f"{days}d ago"
    if days < 60:
        return f"{days // 7}w ago"
    if days < 730:
        return f"{days // 30}mo ago"
    return f"{days // 365}y ago"


def remote_parts(state: RepoState) -> list[str]:
    """State against the remote in the GIT column (#285).

    `↓N ↑N` = current branch against the tracked branch, the same numbers as `↓ ↑` in Sync;
    `⎇N` = unpushed commits in other local branches. Without a tracked branch (and for a result
    from an older version) `↑N` = unpushed commits in all branches."""
    if state.ahead is None or state.behind is None:
        return [f"↑{state.unpushed}"] if state.unpushed else []
    parts = []
    if state.behind:
        parts.append(f"↓{state.behind}")
    if state.ahead:
        parts.append(f"↑{state.ahead}")
    if (other := state.unpushed - state.ahead) > 0:
        parts.append(f"⎇{other}")
    return parts


def git_state(repo: RepoResult) -> str:
    if repo.untrusted_owner:
        return "safe.dir ✗"
    if repo.stale_copy is not None:
        return "copy ✗"
    if repo.hosting_only:
        return "hosting only"
    parts = []
    if repo.state.uncommitted:
        parts.append(f"~{repo.state.uncommitted}")
    parts.extend(remote_parts(repo.state))
    if repo.state.detached:
        parts.append("detached")
    if not repo.remotes:
        parts.append("no remote")
    if not parts and repo.archived:
        parts.append("archive")
    return " ".join(parts) or "clean"


def home_path(path: str) -> str:
    home = str(Path.home())
    return "~" + path[len(home) :] if path == home or path.startswith(home + "/") else path


def printable(text: str) -> str:
    """Text from the hosting without control characters (C0, C1, ESC…), so no sequences can be sent to the terminal."""
    return "".join(c if c.isprintable() else "?" for c in text)


def truncate(text: str, width: int) -> str:
    if width <= 0:
        return ""
    if len(text) <= width:
        return text
    return text[: max(0, width - 1)] + "…"


def pad(text: Text | str, width: int, style: Style | str | None = None) -> Text:
    t = text.copy() if isinstance(text, Text) else Text(text, style=style or "")
    t.truncate(width, overflow="ellipsis")
    t.pad_right(width - t.cell_len)
    return t


# Editors offered by Settings if they are in PATH: (command, name, graphical).
# A graphical one starts in the background, a terminal one suspends the TUI until you close it.
KNOWN_EDITORS: tuple[tuple[str, str, bool], ...] = (
    ("nvim", "Neovim", False),
    ("vim", "Vim", False),
    ("vi", "vi", False),
    ("nano", "nano", False),
    ("micro", "micro", False),
    ("hx", "Helix", False),
    ("helix", "Helix", False),
    ("kak", "Kakoune", False),
    ("emacs", "Emacs", False),
    ("code", "VS Code", True),
    ("codium", "VSCodium", True),
    ("subl", "Sublime Text", True),
    ("zed", "Zed", True),
    ("gedit", "gedit", True),
    ("gnome-text-editor", "GNOME Text Editor", True),
    ("kate", "Kate", True),
)
GUI_EDITORS = {cmd for cmd, _label, gui in KNOWN_EDITORS if gui}


def available_editors() -> list[tuple[str, str]]:
    """Installed known editors as (command, label) – for the choice in Settings."""
    return [
        (cmd, f"{label} ({cmd})" + (" · window" if gui else ""))
        for cmd, label, gui in KNOWN_EDITORS
        if shutil.which(cmd)
    ]


def resolve_editor(editor: str | None) -> tuple[str, str]:
    """Which editor starts and why: (command, source). Order: Settings, $VISUAL, $EDITOR, vi."""
    if editor:
        return editor, "Settings"
    for var in ("VISUAL", "EDITOR"):
        if value := os.environ.get(var):
            return value, f"${var}"
    return "vi", "default"


def editor_installed(editor: str) -> bool:
    try:
        parts = shlex.split(editor)
    except ValueError:
        return False
    return bool(parts) and shutil.which(parts[0]) is not None


def is_gui_editor(cmd: list[str]) -> bool:
    return bool(cmd) and Path(cmd[0]).name in GUI_EDITORS


def editor_command(editor: str | None, path: Path, line: int | None) -> list[str]:
    cmd = shlex.split(resolve_editor(editor)[0])
    name = Path(cmd[0]).name
    if line and name in {
        "vi",
        "vim",
        "nvim",
        "nano",
        "micro",
        "kak",
        "helix",
        "hx",
        "emacs",
        "emacsclient",
        "gedit",
    }:
        if name in {"hx", "helix"}:
            return [*cmd, f"{path}:{line}"]
        return [*cmd, f"+{line}", str(path)]
    if line and name in {"code", "codium"}:
        return [*cmd, "--goto", f"{path}:{line}"]
    if line and name in {"subl", "zed"}:
        return [*cmd, f"{path}:{line}"]
    if line and name == "kate":
        return [*cmd, "--line", str(line), str(path)]
    return [*cmd, str(path)]


def open_in_editor_detached(cmd: list[str]) -> None:
    """Graphical editor: start in the background, the TUI keeps running."""
    subprocess.Popen(
        cmd,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        start_new_session=True,
    )


def open_url(url: str) -> bool:
    opener = shutil.which("xdg-open")
    if not opener or not url.startswith(("https://", "http://")):
        return False
    subprocess.Popen(
        [opener, url], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, start_new_session=True
    )
    return True


def wl_copy(text: str) -> bool:
    exe = shutil.which("wl-copy")
    if not exe:
        return False
    try:
        subprocess.run([exe], input=text.encode(), timeout=3, check=True)
    except (subprocess.SubprocessError, OSError):
        return False
    return True
