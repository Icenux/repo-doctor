"""Guard for the principle "repo-doctor works right after installation" (#71).

The app is installed from a package and must work after installation without other programs –
`git` is enough. Nothing the user would have to install (`uv`, `npm`, `pip`, `cargo`, `go`…) may
become a requirement for a feature, and repo-doctor must not run them on the user's behalf.
Optional programs (`gitleaks`, `notify-send`, `xdg-open`, `wl-copy`, `gpg`, `systemctl`,
`sendmail`) have a fallback and are listed here explicitly. If you add another one, put it in
`OPTIONAL_PROGRAMS` with a reason and make sure the app keeps working without it (only with the
feature turned off).
"""

from __future__ import annotations

import ast
from pathlib import Path

SRC = Path(__file__).parent.parent / "src" / "repo_doctor"

# modules that may run programs (git is always required, the others are optional)
PROCESS_MODULES = {
    "gitwrap.py",  # git – the only required program
    "tools.py",  # optional tools: installation via the distribution's package manager
    "update.py",  # update signature verification (gpg, optional)
    "notify.py",  # notify-send, sendmail
    "schedule.py",  # systemctl --user
    "forges/tokens.py",  # helper for hosting tokens
    "tui/util.py",  # xdg-open, wl-copy, editor
    "tui/screens/detail.py",  # opening in an editor
    "checks/secrets.py",  # gitleaks (optional, the built-in scanner is the fallback)
}
OPTIONAL_PROGRAMS = {
    "gpg",
    "gpgv",
    "notify-send",
    "sendmail",
    "xdg-open",
    "wl-copy",
    "systemctl",
    "repo-doctor",
    "sudo",
    "gitleaks",
}
# package managers and language tools that must not be run or required
FORBIDDEN = {
    "uv",
    "uvx",
    "pip",
    "pip3",
    "pipx",
    "poetry",
    "pdm",
    "npm",
    "npx",
    "yarn",
    "pnpm",
    "bun",
    "node",
    "cargo",
    "rustc",
    "go",
    "python",
    "python3",
}


def _sources() -> list[Path]:
    return sorted(p for p in SRC.rglob("*.py") if "__pycache__" not in p.parts)


def _calls_which(tree: ast.AST) -> list[str]:
    names: list[str] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Call) and node.args:
            func = node.func
            is_which = (isinstance(func, ast.Attribute) and func.attr == "which") or (
                isinstance(func, ast.Name) and func.id == "which"
            )
            arg = node.args[0]
            if is_which and isinstance(arg, ast.Constant) and isinstance(arg.value, str):
                names.append(arg.value)
    return names


def test_only_known_modules_start_processes() -> None:
    offenders = []
    for path in _sources():
        rel = path.relative_to(SRC).as_posix()
        tree = ast.parse(path.read_text("utf-8"))
        imports = {
            alias.name
            for node in ast.walk(tree)
            if isinstance(node, ast.Import)
            for alias in node.names
        }
        if "subprocess" in imports and rel not in PROCESS_MODULES:
            offenders.append(rel)
    assert not offenders, (
        f"{offenders} run programs. repo-doctor must work after installation without other tools "
        "(git is enough) – write the solution in Python, see repo_doctor/lockfiles. If the program "
        "is really optional, add the module to PROCESS_MODULES in tests/test_no_external_tools.py."
    )


def test_no_package_manager_is_looked_up_or_run() -> None:
    offenders = []
    for path in _sources():
        rel = path.relative_to(SRC).as_posix()
        tree = ast.parse(path.read_text("utf-8"))
        for name in _calls_which(tree):
            if name in FORBIDDEN or name not in OPTIONAL_PROGRAMS:
                offenders.append(f"{rel}: which({name!r})")
        if rel in PROCESS_MODULES:
            for node in ast.walk(tree):
                if isinstance(node, (ast.List, ast.Tuple)) and node.elts:
                    first = node.elts[0]
                    if isinstance(first, ast.Constant) and first.value in FORBIDDEN:
                        offenders.append(f"{rel}:{node.lineno}: command {first.value!r}")
    assert not offenders, offenders


def test_lockfile_fix_needs_no_program() -> None:
    """Fixing lockfiles is pure Python: neither the `lockfiles` package nor the dependency check runs anything."""
    for rel in [
        *(p.relative_to(SRC).as_posix() for p in (SRC / "lockfiles").glob("*.py")),
        "checks/deps.py",
    ]:
        text = (SRC / rel).read_text("utf-8")
        assert "subprocess" not in text and "os.system" not in text, rel
