"""Soubory, které po otevření repa v editoru, terminálu nebo AI asistentovi spustí příkaz.

Jen čte soubory sledované gitem (to, co přijde s cizím repem), nic nespouští.
"""

from __future__ import annotations

import json
import re
from pathlib import PurePosixPath
from typing import Any

from repo_doctor.checks.base import Check, RepoContext, register
from repo_doctor.i18n import N_, _
from repo_doctor.masking import redact_url_credentials
from repo_doctor.models import Category, Finding, Severity
from repo_doctor.secrets_scan import scan_line

MAX_FINDINGS = 50
PREVIEW = 80
NAME_PREVIEW = 40
# hodnoty z repa se prověřují jako konfigurace, aby platila i pravidla jen pro konfigurační soubory
SCAN_AS = "autorun.env"

# devcontainer: příkazy životního cyklu; initializeCommand běží na hostiteli, ostatní v kontejneru
DEVCONTAINER_HOST = ("initializeCommand",)
DEVCONTAINER_CONTAINER = (
    "onCreateCommand",
    "updateContentCommand",
    "postCreateCommand",
    "postStartCommand",
    "postAttachCommand",
)

# .vscode/settings.json: volby, které určují spouštěný program nebo vypínají ochranu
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
# hodnota, při které je volba riziková (vypnutá ochrana)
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
    """Soubor `names` přímo ve složce `folder` (celá složka cesty, v kořeni i v podsložce).

    `foo.vscode/tasks.json` ani `.vscode.bak/tasks.json` nastavení VS Code nejsou (#273)."""
    return len(parts) >= 2 and parts[-2] == folder and parts[-1] in names


def strip_jsonc(text: str) -> str:
    """Odstraní komentáře (`//`, `/* */`) a koncové čárky z JSONC (VS Code, devcontainer)."""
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
    if isinstance(value, dict):  # devcontainer: pojmenované paralelní příkazy
        return "; ".join(_command_text(v) for v in value.values())
    return str(value)


def _has_secret(text: str) -> bool:
    # přímo scan_line: výjimky podle cesty ani přeskakování dlouhých řádků tu neplatí
    return any(True for _m in scan_line(text, SCAN_AS, 1))


def preview(command: str, path: str, limit: int = PREVIEW) -> str:
    """Zkrácený text z repa pro zprávu – bez přihlašovacích údajů a bez tajemství."""
    one_line = " ".join(str(command).split())
    if _has_secret(one_line):
        return _("(příkaz obsahuje tajemství – viz secrets-tree)")
    one_line = redact_url_credentials(one_line)
    return one_line if len(one_line) <= limit else one_line[: limit - 1] + "…"


def name(value: Any, path: str) -> str:
    """Název z repa (úloha, server, událost) – stejně ošetřený jako příkaz, kratší."""
    return preview(str(value), path, NAME_PREVIEW)


@register
class AutorunFiles(Check):
    id = "autorun-files"
    title = N_("Soubory spouštějící kód při otevření repa")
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
                        _(
                            "direnv spustí .envrc jako shellový skript při vstupu do složky "
                            "(po `direnv allow`)"
                        ),
                        path=path,
                        key=f"envrc:{path}",
                    )
                )
            elif _in_dir(parts, ".claude", CLAUDE_SETTINGS_NAMES):
                # i v podsložce monorepa: agent spuštěný v ní načte její nastavení (#273)
                findings.extend(self._claude_settings(repo, path))
            elif lower in MCP_FILES:
                findings.extend(self._mcp(repo, path))
            if lower in AI_INSTRUCTIONS or lower.startswith(AI_DIRS):
                ai_files.append(path)
        # hlásí se vždy, i ve vlastním repu: místní klon nemusí odpovídat tomu, co je na hostingu (#285)
        for path in ai_files:
            findings.append(
                self.finding(
                    _(
                        "instrukce pro AI asistenta – asistent je čte jako pokyny (může podle "
                        "nich spouštět příkazy nebo měnit soubory); než ho v repu spustíš, "
                        "zkontroluj, co v nich je"
                    ),
                    severity=Severity.LOW,
                    path=path,
                    key=f"ai-instructions:{path}",
                )
            )
        # při překročení limitu mají přednost závažnější nálezy
        findings.sort(key=lambda f: -f.severity.rank)
        return findings[:MAX_FINDINGS]

    # -- jednotlivé soubory --------------------------------------------
    def _load(self, repo: RepoContext, path: str) -> tuple[str | None, Any]:
        text = repo.read_text(path)
        return text, (load_jsonc(text) if text is not None else None)

    def _unreadable(self, path: str) -> Finding:
        """Soubor, který se spouští sám, ale nejde přečíst – raději nahlásit než mlčet."""
        return self.finding(
            _(
                "soubor nejde přečíst (symlink, binární, příliš velký nebo neplatný JSON) – "
                "nástroj ho přesto může použít, zkontroluj ho ručně"
            ),
            path=path,
            key=f"unreadable:{path}",
        )

    def _tasks(self, repo: RepoContext, path: str) -> list[Finding]:
        text, doc = self._load(repo, path)
        if text is None:
            return [self._unreadable(path)]
        tasks = doc.get("tasks") if isinstance(doc, dict) else None
        if not isinstance(tasks, list):
            # nečitelný JSON: aspoň řádkové hledání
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
        message = _(
            "úloha „{label}“ se spustí sama při otevření složky (runOn: folderOpen)"
        ).format(label=label)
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
                            _("{key} = {value} vypíná ochranu VS Code před cizím kódem").format(
                                key=key, value=json.dumps(value)
                            ),
                            path=path,
                            key=f"vscode-setting:{path}:{key}",
                        )
                    )
            elif key in VSCODE_EXACT or key.startswith(VSCODE_PREFIXES):
                out.append(
                    self.finding(
                        _(
                            "{key} určuje program nebo prostředí, které VS Code či rozšíření "
                            "spustí po otevření repa"
                        ).format(key=name(key, path)),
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
            where = _("na hostiteli") if key in DEVCONTAINER_HOST else _("v kontejneru")
            out.append(
                self.finding(
                    _("{key} spustí příkaz {where} při otevření v dev containeru: {cmd}").format(
                        key=key, where=where, cmd=preview(_command_text(value), path)
                    ),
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
                    _("hooky Claude Code ({events}) spouštějí příkazy: {cmd}").format(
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
                    _("statusLine Claude Code spouští příkaz: {cmd}").format(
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
                    _("MCP server „{name}“ spustí příkaz: {cmd}").format(
                        name=name(server_name, path), cmd=preview(command, path)
                    ),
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
