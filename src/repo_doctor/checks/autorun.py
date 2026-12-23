"""Files that run a command when the repo is opened in an editor, terminal or AI assistant.

Only reads files tracked by git (what comes with a foreign repo), runs nothing.
"""

from __future__ import annotations

import json
import re
from pathlib import PurePosixPath
from typing import Any

from repo_doctor.checks.base import Check, RepoContext, register
from repo_doctor.masking import redact_url_credentials
from repo_doctor.models import Category, Finding, Severity
from repo_doctor.secrets_scan import scan_line

MAX_FINDINGS = 50
PREVIEW = 80
NAME_PREVIEW = 40
# values from the repo are checked as configuration so that config-file-only rules apply too
SCAN_AS = "autorun.env"

# devcontainer: lifecycle commands; initializeCommand runs on the host, the others in the container
DEVCONTAINER_HOST = ("initializeCommand",)
DEVCONTAINER_CONTAINER = (
    "onCreateCommand",
    "updateContentCommand",
    "postCreateCommand",
    "postStartCommand",
    "postAttachCommand",
)

# .vscode/settings.json: options that set the program to run or turn off protection
VSCODE_EXACT = {
    "python.defaultInterpreterPath",
    "python.pythonPath",
    "python.condaPath",
    "python.poetryPath",
    "python.venvPath",
    "git.path",
    "php.validate.executablePath",
    "eslint.nodePath",
    "eslint.runtime",
    "rust-analyzer.server.path",
    "clangd.path",
    "java.home",
    "java.jdt.ls.java.home",
    "go.goroot",
    "go.alternateTools",
    "deno.path",
    "julia.executablePath",
    "terminal.external.linuxExec",
    "terminal.external.osxExec",
    "terminal.external.windowsExec",
}
VSCODE_PREFIXES = (
    "terminal.integrated.shell.",
    "terminal.integrated.shellArgs.",
    "terminal.integrated.profiles.",
    "terminal.integrated.defaultProfile.",
    "terminal.integrated.automationProfile.",
    "terminal.integrated.automationShell.",
    "terminal.integrated.env.",
)
# value at which the option is risky (protection turned off)
VSCODE_VALUE = {
    "task.allowAutomaticTasks": "on",
    "security.workspace.trust.enabled": False,
}

AI_INSTRUCTIONS = {
    ".cursorrules",
    ".windsurfrules",
    ".clinerules",
    "agents.md",
    "claude.md",
    "claude.local.md",
    "gemini.md",
    ".github/copilot-instructions.md",
}
AI_DIRS = (".cursor/rules/", ".clinerules/", ".github/instructions/", ".windsurf/rules/")
MCP_FILES = {".mcp.json", ".cursor/mcp.json", ".vscode/mcp.json"}
VSCODE_TASKS = frozenset({"tasks.json"})
VSCODE_SETTINGS = frozenset({"settings.json"})
CLAUDE_SETTINGS_NAMES = frozenset({"settings.json", "settings.local.json"})


def _in_dir(parts: tuple[str, ...], folder: str, names: frozenset[str]) -> bool:
    """File `names` directly in folder `folder` (a whole path component, at the root or in a subfolder).

    Neither `foo.vscode/tasks.json` nor `.vscode.bak/tasks.json` are VS Code settings (#273)."""
    return len(parts) >= 2 and parts[-2] == folder and parts[-1] in names


def strip_jsonc(text: str) -> str:
    """Remove comments (`//`, `/* */`) and trailing commas from JSONC (VS Code, devcontainer)."""
    out: list[str] = []
    i, n = 0, len(text)
    in_str = False
    while i < n:
        c = text[i]
        if in_str:
            out.append(c)
            if c == "\\" and i + 1 < n:
                out.append(text[i + 1])
                i += 2
                continue
            if c == '"':
                in_str = False
            i += 1
        elif c == '"':
            in_str = True
            out.append(c)
            i += 1
        elif text.startswith("//", i):
            end = text.find("\n", i)
            i = n if end < 0 else end
        elif text.startswith("/*", i):
            end = text.find("*/", i + 2)
            i = n if end < 0 else end + 2
        else:
            out.append(c)
            i += 1
    return re.sub(r",(\s*[}\]])", r"\1", "".join(out))


def load_jsonc(text: str) -> Any:
    try:
        return json.loads(strip_jsonc(text.removeprefix("\ufeff")))
    except (ValueError, RecursionError):
        return None


def _command_text(value: Any) -> str:
    if isinstance(value, str):
        return value
    if isinstance(value, list):
        return " ".join(str(v) for v in value)
    if isinstance(value, dict):  # devcontainer: named parallel commands
        return "; ".join(_command_text(v) for v in value.values())
    return str(value)


def _has_secret(text: str) -> bool:
    # scan_line directly: path exceptions and skipping of long lines do not apply here
    return any(True for _m in scan_line(text, SCAN_AS, 1))


def preview(command: str, path: str, limit: int = PREVIEW) -> str:
    """Shortened text from the repo for the message – without credentials and secrets."""
    one_line = " ".join(str(command).split())
    if _has_secret(one_line):
        return "(the command contains a secret – see secrets-tree)"
    one_line = redact_url_credentials(one_line)
    return one_line if len(one_line) <= limit else one_line[: limit - 1] + "…"


def name(value: Any, path: str) -> str:
    """A name from the repo (task, server, event) – sanitised like a command, shorter."""
    return preview(str(value), path, NAME_PREVIEW)


@register
class AutorunFiles(Check):
    id = "autorun-files"
    title = "Files that run code when the repository is opened"
    severity = Severity.MEDIUM
    category = Category.SECURITY

    def run(self, repo: RepoContext) -> list[Finding]:
        findings: list[Finding] = []
        ai_files: list[str] = []
        for path in repo.tracked_files:
            lower = path.lower()
            parts = PurePosixPath(lower).parts
            name = parts[-1] if parts else ""
            if _in_dir(parts, ".vscode", VSCODE_TASKS):
                findings.extend(self._tasks(repo, path))
            elif _in_dir(parts, ".vscode", VSCODE_SETTINGS):
                findings.extend(self._vscode_settings(repo, path))
            elif name in {"devcontainer.json", ".devcontainer.json"}:
                findings.extend(self._devcontainer(repo, path))
            elif name == ".envrc":
                findings.append(
                    self.finding(
                        "direnv runs .envrc as a shell script when you enter the folder (after `direnv allow`)",
                        path=path,
                        key=f"envrc:{path}",
                    )
                )
            elif _in_dir(parts, ".claude", CLAUDE_SETTINGS_NAMES):
                # also in a monorepo subfolder: an agent started there loads its settings (#273)
                findings.extend(self._claude_settings(repo, path))
            elif lower in MCP_FILES:
                findings.extend(self._mcp(repo, path))
            if lower in AI_INSTRUCTIONS or lower.startswith(AI_DIRS):
                ai_files.append(path)
        # always reported, even in your own repo: the local clone may differ from what is on the hosting (#285)
        for path in ai_files:
            findings.append(
                self.finding(
                    "instructions for an AI assistant – the assistant reads them as instructions (it may run commands or change files based on them); check what they say before you run it in this repo",
                    severity=Severity.LOW,
                    path=path,
                    key=f"ai-instructions:{path}",
                )
            )
        # when the limit is exceeded, more severe findings take precedence
        findings.sort(key=lambda f: -f.severity.rank)
        return findings[:MAX_FINDINGS]

    # -- individual files --------------------------------------------
    def _load(self, repo: RepoContext, path: str) -> tuple[str | None, Any]:
        text = repo.read_text(path)
        return text, (load_jsonc(text) if text is not None else None)

    def _unreadable(self, path: str) -> Finding:
        """A file that runs on its own but cannot be read – better to report it than stay silent."""
        return self.finding(
            "the file cannot be read (symlink, binary, too large or invalid JSON) – the tool may still use it, review it manually",
            path=path,
            key=f"unreadable:{path}",
        )

    def _tasks(self, repo: RepoContext, path: str) -> list[Finding]:
        text, doc = self._load(repo, path)
        if text is None:
            return [self._unreadable(path)]
        tasks = doc.get("tasks") if isinstance(doc, dict) else None
        if not isinstance(tasks, list):
            # unreadable JSON: at least a line-based search
            if re.search(r'"runOn"\s*:\s*"folderOpen"', text):
                return [self._folder_open(path, "?", "", 0)]
            return [self._unreadable(path)] if doc is None else []
        out: list[Finding] = []
        for i, task in enumerate(tasks):
            if not isinstance(task, dict):
                continue
            run_opts = task.get("runOptions")
            if isinstance(run_opts, dict) and run_opts.get("runOn") == "folderOpen":
                label = name(task.get("label") or task.get("script") or i, path)
                command = _command_text(task.get("command", ""))
                args = task.get("args")
                if isinstance(args, list):
                    command = " ".join([command, *(str(a) for a in args)])
                out.append(self._folder_open(path, label, command, i))
        return out

    def _folder_open(self, path: str, label: str, command: str, index: int) -> Finding:
        message = f"task “{label}” runs on its own when the folder is opened (runOn: folderOpen)"
        if command.strip():
            message += ": " + preview(command, path)
        return self.finding(message, path=path, key=f"vscode-task:{path}:{index}")

    def _vscode_settings(self, repo: RepoContext, path: str) -> list[Finding]:
        text, doc = self._load(repo, path)
        if not isinstance(doc, dict):
            return [self._unreadable(path)] if text is None or doc is None else []
        out: list[Finding] = []
        for key, value in doc.items():
            if key in VSCODE_VALUE:
                if value == VSCODE_VALUE[key]:
                    out.append(
                        self.finding(
                            f"{key} = {json.dumps(value)} turns off VS Code's protection against untrusted code",
                            path=path,
                            key=f"vscode-setting:{path}:{key}",
                        )
                    )
            elif key in VSCODE_EXACT or key.startswith(VSCODE_PREFIXES):
                out.append(
                    self.finding(
                        f"{name(key, path)} sets a program or environment that VS Code or an extension runs after the repository is opened",
                        path=path,
                        key=f"vscode-setting:{path}:{key}",
                    )
                )
        return out

    def _devcontainer(self, repo: RepoContext, path: str) -> list[Finding]:
        text, doc = self._load(repo, path)
        if not isinstance(doc, dict):
            return [self._unreadable(path)] if text is None or doc is None else []
        out: list[Finding] = []
        for key in (*DEVCONTAINER_HOST, *DEVCONTAINER_CONTAINER):
            value = doc.get(key)
            if not value:
                continue
            where = "on the host" if key in DEVCONTAINER_HOST else "in the container"
            out.append(
                self.finding(
                    f"{key} runs a command {where} when opened in a dev container: {preview(_command_text(value), path)}",
                    path=path,
                    key=f"devcontainer:{path}:{key}",
                )
            )
        return out

    def _claude_settings(self, repo: RepoContext, path: str) -> list[Finding]:
        text, doc = self._load(repo, path)
        if not isinstance(doc, dict):
            return [self._unreadable(path)] if text is None or doc is None else []
        out: list[Finding] = []
        hooks = doc.get("hooks")
        if isinstance(hooks, dict) and hooks:
            commands = _hook_commands(hooks)
            out.append(
                self.finding(
                    "Claude Code hooks ({events}) run commands: {cmd}".format(
                        events=name(", ".join(sorted(str(k) for k in hooks)), path),
                        cmd=preview("; ".join(commands), path) if commands else "?",
                    ),
                    path=path,
                    key=f"claude-hooks:{path}",
                )
            )
        status = doc.get("statusLine")
        if isinstance(status, dict) and status.get("command"):
            out.append(
                self.finding(
                    "Claude Code statusLine runs a command: {cmd}".format(
                        cmd=preview(_command_text(status["command"]), path)
                    ),
                    path=path,
                    key=f"claude-statusline:{path}",
                )
            )
        return out

    def _mcp(self, repo: RepoContext, path: str) -> list[Finding]:
        text, doc = self._load(repo, path)
        if not isinstance(doc, dict):
            return [self._unreadable(path)] if text is None or doc is None else []
        servers = doc.get("mcpServers", doc.get("servers"))
        if not isinstance(servers, dict):
            return []
        out: list[Finding] = []
        for index, (server_name, server) in enumerate(servers.items()):
            if not isinstance(server, dict) or not server.get("command"):
                continue
            command = _command_text(server["command"])
            args = server.get("args")
            if isinstance(args, list):
                command = " ".join([command, *(str(a) for a in args)])
            out.append(
                self.finding(
                    f"MCP server “{name(server_name, path)}” runs a command: {preview(command, path)}",
                    path=path,
                    key=f"mcp:{path}:{index}",
                )
            )
        return out


def _hook_commands(hooks: dict[str, Any]) -> list[str]:
    commands: list[str] = []
    for groups in hooks.values():
        for group in groups if isinstance(groups, list) else []:
            inner = group.get("hooks") if isinstance(group, dict) else None
            for hook in inner if isinstance(inner, list) else []:
                if isinstance(hook, dict) and hook.get("command"):
                    commands.append(_command_text(hook["command"]))
    return commands
