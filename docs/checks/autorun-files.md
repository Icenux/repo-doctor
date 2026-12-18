# autorun-files – Soubory spouštějící kód při otevření repa

**Kategorie:** Bezpečnost · **Severity:** MED · **Automatická oprava:** ne

## Co kontrola hledá

Soubory sledované gitem, podle kterých editor, terminál nebo AI asistent po otevření repa sám spustí příkaz:

- `.vscode/tasks.json` – úloha s `"runOptions": {"runOn": "folderOpen"}` se spustí při otevření složky.
- `.vscode/settings.json` – volby, které určují spouštěný program nebo prostředí (`python.defaultInterpreterPath`, `git.path`, `terminal.integrated.shell.*`, `terminal.integrated.profiles.*`, `terminal.integrated.env.*`, cesty k jazykovým serverům…), a volby vypínající ochranu (`task.allowAutomaticTasks: "on"`, `security.workspace.trust.enabled: false`).
- `devcontainer.json` (`.devcontainer/`, `.devcontainer.json`) – `initializeCommand` (běží na hostiteli), `onCreateCommand`, `updateContentCommand`, `postCreateCommand`, `postStartCommand`, `postAttachCommand`.
- `.envrc` – direnv ho po `direnv allow` spouští jako shellový skript při každém vstupu do složky.
- `.claude/settings.json` a `.claude/settings.local.json` – hooky a `statusLine` Claude Code, i v podsložkách monorepa (agent spuštěný v podsložce načte její nastavení); `.mcp.json`, `.cursor/mcp.json`, `.vscode/mcp.json` – příkazy MCP serverů.
- Instrukce pro AI asistenty (`AGENTS.md`, `CLAUDE.md`, `GEMINI.md`, `.cursorrules`, `.windsurfrules`, `.clinerules`, `.cursor/rules/`, `.github/copilot-instructions.md`) – jen informativně (LOW): nic nespouštějí, ale asistent je čte jako pokyny. Hlásí se i ve vlastním repu (místní klon nemusí odpovídat tomu, co je na hostingu), s neutrální radou zkontrolovat je před spuštěním asistenta.

Složky `.vscode` a `.claude` musí být celou složkou cesty (v kořeni i v podsložce, např. `packages/web/.claude/`); `foo.vscode/` ani `x.claude/` se nepočítají. Soubory se jen čtou (JSON s komentáři jako ve VS Code), nic se nespouští. Netrackované soubory se nehlásí – jde o to, co přijde s cizím repem. Zpráva ukazuje zkrácený příkaz bez přihlašovacích údajů; obsahuje-li tajemství, místo příkazu je jen upozornění (tajemství hlásí `secrets-tree`).

## Proč to vadí

Kdo otevře cizí repo, spustí tím kód jeho autora: úloha `folderOpen`, příkaz dev containeru nebo hook asistenta proběhne bez dalšího potvrzení nebo po jediném kliknutí („Trust“, „Allow“). Útočník tak může krást tokeny z prostředí a soubory z domovské složky. Instrukce pro AI asistenty mohou asistenta navést ke spuštění příkazů nebo odeslání dat (prompt injection). repo-doctor sám tyto soubory nikdy nespouští, ale editor a asistenti ano.

## Postup

1. U cizího repa si soubory přečti dřív, než ho otevřeš v editoru nebo asistentovi; ve VS Code ho otevři v omezeném režimu (Restricted Mode).
2. U vlastního repa ověř, že příkaz je opravdu potřeba spouštět automaticky; jinak ho změň na ruční úlohu (odeber `runOn: folderOpen`).
3. Cesty k programům v `.vscode/settings.json` patří do uživatelského nastavení, ne do repa.
4. Je-li vše v pořádku, nález potlač přes allowlist.
