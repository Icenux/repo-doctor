# autorun-files – Files that run code when the repository is opened

**Category:** Security · **Severity:** MED · **Automatic fix:** no

## What the check looks for

Files tracked by git that make an editor, terminal or AI assistant run a command on its own after the repository is opened:

- `.vscode/tasks.json` – a task with `"runOptions": {"runOn": "folderOpen"}` runs when the folder is opened.
- `.vscode/settings.json` – settings that choose the program or environment that gets run (`python.defaultInterpreterPath`, `git.path`, `terminal.integrated.shell.*`, `terminal.integrated.profiles.*`, `terminal.integrated.env.*`, language server paths...), and settings that turn protection off (`task.allowAutomaticTasks: "on"`, `security.workspace.trust.enabled: false`).
- `devcontainer.json` (`.devcontainer/`, `.devcontainer.json`) – `initializeCommand` (runs on the host), `onCreateCommand`, `updateContentCommand`, `postCreateCommand`, `postStartCommand`, `postAttachCommand`.
- `.envrc` – after `direnv allow`, direnv runs it as a shell script every time you enter the folder.
- `.claude/settings.json` and `.claude/settings.local.json` – Claude Code hooks and `statusLine`, also in subfolders of a monorepo (an agent started in a subfolder loads its settings); `.mcp.json`, `.cursor/mcp.json`, `.vscode/mcp.json` – MCP server commands.
- Instructions for AI assistants (`AGENTS.md`, `CLAUDE.md`, `GEMINI.md`, `.cursorrules`, `.windsurfrules`, `.clinerules`, `.cursor/rules/`, `.github/copilot-instructions.md`) – informational only (LOW): they run nothing, but the assistant reads them as instructions. They are reported in your own repo too (a local clone need not match what is on the hosting), with neutral advice to check them before running the assistant.

The `.vscode` and `.claude` folders must be a whole path component (at the root or in a subfolder, e.g. `packages/web/.claude/`); `foo.vscode/` or `x.claude/` do not count. The files are only read (JSON with comments, as in VS Code); nothing is run. Untracked files are not reported – what matters is what arrives with someone else's repository. The message shows a shortened command without credentials; if it contains a secret, a notice is shown instead of the command (the secret is reported by `secrets-tree`).

## Why it matters

Opening someone else's repository runs its author's code: a `folderOpen` task, a dev container command or an assistant hook runs without any further confirmation, or after a single click ("Trust", "Allow"). An attacker can steal tokens from the environment and files from the home folder this way. Instructions for AI assistants can lead the assistant to run commands or send data away (prompt injection). repo-doctor never runs these files itself, but editors and assistants do.

## Steps

1. With someone else's repository, read these files before opening it in an editor or assistant; in VS Code, open it in Restricted Mode.
2. In your own repository, make sure the command really has to run automatically; otherwise turn it into a manual task (remove `runOn: folderOpen`).
3. Program paths in `.vscode/settings.json` belong in user settings, not in the repository.
4. If everything is fine, suppress the finding with the allowlist.
