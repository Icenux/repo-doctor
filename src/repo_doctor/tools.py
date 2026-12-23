"""Optional system tools: status, install plan and the gitleaks download.

System packages are installed by the distribution's package manager (`sudo apt-get install …`
etc.) run visibly in the terminal – repo-doctor itself never gains root. Where the distribution
lacks gitleaks (Debian 12, Ubuntu 22.04), the official binary is downloaded to
`~/.local/share/repo-doctor/tools` and verified against the SHA-256 written here in the code
(not against a checksum downloaded from the same place).
"""

from __future__ import annotations

import os
import shutil
import subprocess
import tarfile
import tempfile
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Literal

import httpx

from repo_doctor import paths

ManagerName = Literal["apt", "dnf", "pacman", "zypper"]
Runner = Callable[[list[str]], "subprocess.CompletedProcess[str]"]


class ToolsError(Exception):
    """Tool installation failed; the message is for the user."""


@dataclass(frozen=True)
class Download:
    """Binary downloaded outside the package manager – version and checksum are pinned in the code."""

    name: str
    version: str
    url: str
    sha256: str
    member: str  # path of the binary inside the tar.gz


GITLEAKS_VERSION = "8.30.1"
GITLEAKS = Download(
    name="gitleaks",
    version=GITLEAKS_VERSION,
    url=(
        f"https://github.com/gitleaks/gitleaks/releases/download/v{GITLEAKS_VERSION}/"
        f"gitleaks_{GITLEAKS_VERSION}_linux_x64.tar.gz"
    ),
    sha256="551f6fc83ea457d62a0d98237cbad105af8d557003051f41f3e7ca7b3f2470eb",
    member="gitleaks",
)


@dataclass(frozen=True)
class Tool:
    id: str
    binary: str
    purpose: str
    packages: dict[ManagerName, str]
    download: Download | None = None


def _same(pkg: str) -> dict[ManagerName, str]:
    return {"apt": pkg, "dnf": pkg, "pacman": pkg, "zypper": pkg}


TOOLS: tuple[Tool, ...] = (
    Tool(
        "gitleaks",
        "gitleaks",
        "faster and more accurate secret scan",
        _same("gitleaks"),
        GITLEAKS,
    ),
    Tool(
        "wl-clipboard",
        "wl-copy",
        "copying the path to the clipboard (Wayland)",
        _same("wl-clipboard"),
    ),
    Tool("xdg-utils", "xdg-open", "opening the repo on the web", _same("xdg-utils")),
    Tool(
        "libnotify",
        "notify-send",
        "desktop notifications of the scheduled scan",
        {
            "apt": "libnotify-bin",
            "dnf": "libnotify",
            "pacman": "libnotify",
            "zypper": "libnotify-tools",
        },
    ),
)


def tools_dir() -> Path:
    return paths.data_dir() / "tools"


def find(binary: str) -> str | None:
    """Path to the tool: from PATH, otherwise from repo-doctor's downloaded tools folder."""
    found = shutil.which(binary)
    if found:
        return found
    local = tools_dir() / binary
    return str(local) if local.is_file() and os.access(local, os.X_OK) else None


def downloaded_version(name: str) -> str | None:
    """Version of the binary downloaded by repo-doctor (marker file next to it), otherwise None."""
    try:
        return (tools_dir() / f"{name}.version").read_text("utf-8").strip() or None
    except OSError:
        return None


@dataclass(frozen=True)
class ToolStatus:
    tool: Tool
    path: str | None
    downloaded: bool = False  # binary from repo-doctor's folder, not from the system
    version: str | None = None  # only for a downloaded binary

    @property
    def installed(self) -> bool:
        return self.path is not None

    @property
    def outdated(self) -> bool:
        """The downloaded binary differs from the version pinned in repo-doctor (or is unknown)."""
        d = self.tool.download
        return self.downloaded and d is not None and self.version != d.version

    @property
    def source(self) -> str:
        if self.path is None:
            return "missing"
        if self.downloaded:
            return "downloaded {v}".format(v=self.version or "(unknown version)")
        return "system"


def tool_status(t: Tool) -> ToolStatus:
    path = find(t.binary)
    downloaded = path is not None and Path(path).parent == tools_dir()
    version = downloaded_version(t.binary) if downloaded else None
    return ToolStatus(t, path, downloaded, version)


def status() -> list[ToolStatus]:
    return [tool_status(t) for t in TOOLS]


def missing() -> list[Tool]:
    return [s.tool for s in status() if not s.installed]


def outdated() -> list[Tool]:
    return [s.tool for s in status() if s.outdated]


def remove_download(tool: Tool) -> Path:
    """Delete the binary downloaded by repo-doctor. System packages are left to the package manager."""
    st = tool_status(tool)
    if not st.downloaded or st.path is None:
        raise ToolsError(
            f"{tool.id} was not downloaded by repo-doctor – uninstall it with the package manager."
        )
    target = Path(st.path)
    target.unlink(missing_ok=True)
    (tools_dir() / f"{tool.binary}.version").unlink(missing_ok=True)
    return target


def keyring_status() -> tuple[bool, str]:
    """Is a keyring available for tokens? The keyring is not installed – it must run in the session."""
    try:
        import keyring
        from keyring.backends import chainer, fail

        backend = keyring.get_keyring()
    except Exception as err:  # keyring backends raise various exceptions
        return False, f"keyring not available ({type(err).__name__})"
    if isinstance(backend, fail.Keyring) or (
        isinstance(backend, chainer.ChainerBackend) and not backend.backends
    ):
        return False, "no keyring (Secret Service) is running – tokens go through env or cmd"
    return True, getattr(backend, "name", type(backend).__name__)


# ---------------------------------------------------------------------- package manager
_FAMILIES: dict[str, ManagerName] = {
    "debian": "apt",
    "ubuntu": "apt",
    "fedora": "dnf",
    "rhel": "dnf",
    "centos": "dnf",
    "arch": "pacman",
    "suse": "zypper",
    "opensuse": "zypper",
}


def _os_ids(os_release: Path) -> list[str]:
    try:
        text = os_release.read_text("utf-8")
    except OSError:
        return []
    values: dict[str, str] = {}
    for line in text.splitlines():
        key, sep, value = line.partition("=")
        if sep:
            values[key.strip()] = value.strip().strip("\"'")
    return [values.get("ID", ""), *values.get("ID_LIKE", "").split()]


def _run(cmd: list[str]) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        cmd, capture_output=True, text=True, timeout=120, check=False, stdin=subprocess.DEVNULL
    )


@dataclass(frozen=True)
class PackageManager:
    name: ManagerName
    runner: Runner = field(default=_run, compare=False, repr=False)

    def install_command(self, packages: list[str], *, assume_yes: bool = False) -> list[str]:
        """Without `assume_yes` the package manager asks itself (and shows the dependencies too)."""
        cmd: list[str] = {
            "apt": ["apt-get", "install", *(["-y"] if assume_yes else [])],
            "dnf": ["dnf", "install", *(["-y"] if assume_yes else [])],
            "pacman": ["pacman", "-S", "--needed", *(["--noconfirm"] if assume_yes else [])],
            "zypper": [*(["zypper", "--non-interactive"] if assume_yes else ["zypper"]), "install"],
        }[self.name]
        prefix = [] if os.geteuid() == 0 else ["sudo"]
        return [*prefix, *cmd, *packages]

    def has_package(self, package: str) -> bool:
        """Does the distribution have the package in its repositories? (no root, query only)"""
        query: list[str] = {
            "apt": ["apt-cache", "policy", package],
            "dnf": ["dnf", "-q", "repoquery", "--latest-limit", "1", package],
            "pacman": ["pacman", "-Si", package],
            "zypper": [
                "zypper",
                "--non-interactive",
                "--quiet",
                "search",
                "--match-exact",
                package,
            ],
        }[self.name]
        try:
            proc = self.runner(query)
        except (OSError, subprocess.SubprocessError):
            return False
        if self.name == "apt":
            return any(
                line.strip().startswith("Candidate:") and "(none)" not in line
                for line in proc.stdout.splitlines()
            )
        if self.name == "dnf":
            return proc.returncode == 0 and bool(proc.stdout.strip())
        return proc.returncode == 0


def detect_manager(
    os_release: Path = Path("/etc/os-release"), which: Callable[[str], str | None] = shutil.which
) -> PackageManager | None:
    for os_id in _os_ids(os_release):
        name = _FAMILIES.get(os_id)
        if name is not None and which(name if name != "apt" else "apt-get"):
            return PackageManager(name)
    return None


# ---------------------------------------------------------------------- plan and install
@dataclass
class InstallPlan:
    manager: PackageManager | None
    packages: list[str] = field(default_factory=list)
    downloads: list[Download] = field(default_factory=list)
    manual: list[Tool] = field(default_factory=list)  # unknown distribution – advice only
    assume_yes: bool = False  # `--yes` in the CLI: the package manager no longer asks

    @property
    def command(self) -> list[str] | None:
        if self.manager is None or not self.packages:
            return None
        return self.manager.install_command(self.packages, assume_yes=self.assume_yes)

    @property
    def empty(self) -> bool:
        return not (self.packages or self.downloads or self.manual)


def plan(tools: list[Tool], manager: PackageManager | None) -> InstallPlan:
    result = InstallPlan(manager)
    for tool in tools:
        if manager is not None:
            package = tool.packages[manager.name]
            if tool.download is None or manager.has_package(package):
                result.packages.append(package)
                continue
        if tool.download is not None:
            result.downloads.append(tool.download)
        else:
            result.manual.append(tool)
    return result


def update_plan(tools: list[Tool]) -> InstallPlan:
    """Re-download outdated repo-doctor binaries at the pinned version (without a package manager)."""
    return InstallPlan(None, downloads=[t.download for t in tools if t.download is not None])


def describe(p: InstallPlan) -> list[str]:
    """Lines for the preview before confirmation (TUI and CLI)."""
    lines: list[str] = []
    if p.command:
        lines.append("Runs in the terminal: {join}".format(join=" ".join(p.command)))
    for d in p.downloads:
        lines.append(
            f"Downloads {d.name} {d.version} from GitHub to {tools_dir()} (verifies the SHA-256 pinned in repo-doctor)"
        )
    for tool in p.manual:
        lines.append(f"Install manually: {tool.id} ({tool.purpose})")
    return lines


def run_command(p: InstallPlan, runner: Callable[[list[str]], int] | None = None) -> int:
    """Run the system package install in the current terminal (interactively, because of sudo)."""
    if p.command is None:
        return 0
    if p.command[0] == "sudo" and shutil.which("sudo") is None:
        raise ToolsError("sudo is missing – run the command as root: " + " ".join(p.command[1:]))
    if runner is not None:
        return runner(p.command)
    try:
        return subprocess.run(p.command, check=False).returncode
    except OSError as err:
        raise ToolsError(f"Cannot run the command: {type(err).__name__}") from None


def install_download(
    d: Download, *, client: httpx.Client | None = None, target: Path | None = None
) -> Path:
    """Download the binary, verify the pinned SHA-256 and extract only it from the archive."""
    from repo_doctor.update import UpdateError, _client, _download, _sha256

    target = target or tools_dir()
    paths.ensure_private_dir(target)
    own = client is None
    http = client or _client()
    try:
        with tempfile.TemporaryDirectory(prefix=".download-", dir=target) as tmp:
            archive = Path(tmp) / "archive.tar.gz"
            _download(http, d.url, archive)
            if _sha256(archive) != d.sha256:
                raise ToolsError(
                    f"The {d.name} checksum does not match – the file will not be used."
                )
            staged = Path(tmp) / d.name
            try:
                with tarfile.open(archive, "r:gz") as tar:
                    member = tar.getmember(d.member)
                    source = tar.extractfile(member) if member.isfile() else None
                    if source is None:
                        raise ToolsError(
                            f"The {d.name} archive does not have the expected content."
                        )
                    with source, staged.open("wb") as out:
                        shutil.copyfileobj(source, out)
            except (tarfile.TarError, KeyError):
                raise ToolsError(f"Cannot extract the {d.name} archive.") from None
            staged.chmod(0o755)
            final = target / d.name
            staged.replace(final)
            (target / f"{d.name}.version").write_text(d.version + "\n", "utf-8")
    except httpx.HTTPError as err:
        raise ToolsError(f"Downloading {d.name} failed: {type(err).__name__}") from None
    except UpdateError as err:  # HTTP error or size limit exceeded in _download
        raise ToolsError(str(err)) from None
    finally:
        if own:
            http.close()
    return final
