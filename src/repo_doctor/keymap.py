"""Keyboard shortcut definitions (single source of truth for the TUI, help and README).

Users can remap actions in `config.toml`, section `[keys]` (action → key).
An invalid or conflicting mapping is an error with a clear description.
"""

from __future__ import annotations

import re
from collections.abc import Mapping
from dataclasses import dataclass

CONTEXTS: dict[str, str] = {
    "global": "Global",
    "nav": "Movement",
    "dashboard": "Dashboard (triage)",
    "detail": "Repo card",
    "allow": "Hiding a finding",
    "hidden": "Hidden findings",
    "publish": "Publishing fixes",
    "fix": "Treatment",
    "folders": "Folders",
    "forges": "Hostings",
    "remote": "Remote repos",
    "settings": "Settings",
    "tools": "Tools",
    "export": "Export",
    "cleanup": "Cleanup",
    "sync": "Sync",
    "wizard": "First-run wizard",
    "dialog": "Form dialogs",
}


@dataclass(frozen=True)
class KeyAction:
    id: str
    key: str
    context: str
    description: str
    action: str
    show: bool = True
    label: str = ""  # how to display the key (default: key)
    also: tuple[str, ...] = ()  # other contexts where the action applies (one key, one remapping)
    # meaning of the key (#219): actions with the same meaning may share a key across screens
    meaning: str = ""

    @property
    def display(self) -> str:
        return self.label or display_key(self.key)

    @property
    def contexts(self) -> tuple[str, ...]:
        return (self.context, *self.also)


def _a(
    id: str,
    key: str,
    ctx: str,
    desc: str,
    action: str | None = None,
    *,
    show: bool = True,
    label: str = "",
    also: tuple[str, ...] = (),
    meaning: str = "",
) -> KeyAction:
    return KeyAction(id, key, ctx, desc, action or id, show, label, also, meaning or id)


ACTIONS: tuple[KeyAction, ...] = (
    # global
    _a("help", "question_mark", "global", "help", label="?"),
    _a("help_all", "H", "global", "full help (everything)", show=False),
    _a("command_palette", "ctrl+p", "global", "command palette", show=False),
    # tabs in the top bar (#214); repo card, treatment and publishing live under the Dashboard
    _a("screen_overview", "0", "global", "dashboard (triage)", "go_home_screen", show=False),
    _a("screen_folders", "1", "global", "repo folders", "open_screen('folders')"),
    _a("screen_forges", "2", "global", "hostings (GitHub, Forgejo…)", "open_screen('forges')"),
    _a("screen_remote", "3", "global", "remote repos", "open_screen('remote')", show=False),
    _a("screen_settings", "4", "global", "settings", "open_screen('settings')", show=False),
    _a("screen_export", "5", "global", "export", "open_screen('export')", show=False),
    _a("screen_cleanup", "6", "global", "disk cleanup", "open_screen('cleanup')", show=False),
    _a("screen_sync", "7", "global", "sync", "open_screen('sync')", show=False),
    _a("screen_tools", "8", "global", "tools", "open_screen('tools')", show=False),
    _a("search", "slash", "global", "search repo", label="/"),
    _a("scan_all", "R", "global", "scan all repos"),
    _a(
        "scan_repo",
        "r",
        "global",
        "scan the current version of the selected repo (downloads it, offers to catch up when behind)",
    ),
    _a("scan_fetch", "F", "global", "scan all + git fetch (news from remotes)", show=False),
    _a("cancel_scan", "x", "global", "cancel running scan", show=False),
    _a("toggle_offline", "O", "global", "offline mode (no network checks)", show=False),
    _a("back", "q", "global", "back", "go_back"),
    _a("quit", "ctrl+q", "global", "quit (also stops a running scan)"),
    # movement (applies in all lists)
    _a("cursor_down", "j", "nav", "down", show=False),
    _a("cursor_up", "k", "nav", "up", show=False),
    _a("cursor_top", "g", "nav", "start of list", show=False),
    _a("cursor_bottom", "G", "nav", "end of list", show=False),
    _a("half_page_down", "ctrl+d", "nav", "half page down", show=False),
    _a("half_page_up", "ctrl+u", "nav", "half page up", show=False),
    _a("focus_next", "tab", "nav", "next panel", show=False),
    _a("focus_previous", "shift+tab", "nav", "previous panel", show=False),
    # dashboard
    _a("open_card", "enter", "dashboard", "repo card", label="⏎", meaning="enter"),
    _a("open_fix", "f", "dashboard", "treatment (fixes)", also=("detail",)),
    _a("collapse_band", "z", "dashboard", "collapse / expand group"),
    _a("sort_cycle", "S", "dashboard", "sort by column", show=False),
    _a("sort_reverse", "s", "dashboard", "reverse sorting", show=False),
    _a("filter_high", "alt+1", "dashboard", "filter ▲ HIGH", show=False),
    _a("filter_medium", "alt+2", "dashboard", "filter ◆ MED", show=False),
    _a("filter_low", "alt+3", "dashboard", "filter ● LOW", show=False),
    _a("filter_category", "alt+4", "dashboard", "category filter (cycles)", show=False),
    _a("problems_only", "P", "dashboard", "problem repos only", show=False),
    _a(
        "group_cycle",
        "alt+g",
        "dashboard",
        "group: triage / folder / hosting / remote; on the repo card by action / category",
        show=False,
        also=("detail",),
    ),
    _a(
        "ignore_repo",
        "i",
        "dashboard",
        "ignore repo: greyed out in the IGNORED group (display only, still scanned)",
        show=False,
        also=("detail",),
    ),
    _a("inbox_read", "N", "dashboard", "notifications: mark all as read", show=False),
    # v = switch the screen layout, as on the Publishing fixes page (#285: preview below the list)
    _a("toggle_preview", "v", "dashboard", "preview below the list: hide / show", meaning="view"),
    # repo card
    _a("allowlist", "a", "detail", "hide finding (allowlist)"),
    _a("show_hidden", "h", "detail", "hidden findings (allowlist): what, when and why"),
    _a("open_editor", "o", "detail", "open in editor"),
    _a("open_web", "w", "detail", "open on the web", meaning="web"),
    _a("copy_path", "y", "detail", "copy path"),
    _a("export_sbom", "b", "detail", "export SBOM (CycloneDX)", show=False),
    _a("verify_token", "t", "detail", "ask the provider whether the token still works", show=False),
    _a(
        "publish_open",
        "p",
        "detail",
        "publishing fixes: push, PR, merge and CI state",
        also=("dashboard",),
    ),
    # hiding a finding (#257): reason with a single key
    _a("allow_false_positive", "p", "allow", "false positive", "choose('false_positive')"),
    _a("allow_accepted_risk", "a", "allow", "accepted risk", "choose('accepted_risk')"),
    _a("allow_test_data", "t", "allow", "test data", "choose('test_data')"),
    _a("allow_custom", "v", "allow", "own reason (text)", "choose('custom')"),
    # hidden findings of a repo: what, when and why (allowlist)
    _a("restore_hidden", "a", "hidden", "restore the finding (remove it from the allowlist)"),
    # publishing fixes (push, PR/MR, merge, CI state)
    _a("publish_push", "P", "publish", "push the fix branch"),
    _a("publish_pr", "C", "publish", "create a PR/MR from the fix branch"),
    _a("publish_merge", "M", "publish", "merge the PR on the host (after green CI)"),
    _a("publish_merge_local", "L", "publish", "local merge of the fix (fast-forward)"),
    _a("publish_push_default", "U", "publish", "push the default branch (after a local merge)"),
    _a("publish_refresh", "ctrl+r", "publish", "reload the state (PR, CI)"),
    _a(
        "publish_open_web",
        "w",
        "publish",
        "open the PR/MR (in the progress view the job) on the web",
        meaning="web",
    ),
    _a(
        "publish_auto",
        "D",
        "publish",
        "carry through automatically: push, PR, merge after green CI (in the background)",
        meaning="carry",
    ),
    _a(
        "publish_view",
        "v",
        "publish",
        "switch: table of checks ↔ CI progress (job graph)",
        meaning="view",
    ),
    _a(
        "publish_steps",
        "enter",
        "publish",
        "in the progress view: expand the steps of a job",
        label="⏎",
        meaning="enter",
    ),
    # treatment
    _a("toggle_fix", "space", "fix", "select fix", label="space"),
    _a("select_all", "A", "fix", "select all / none", meaning="select_all"),
    _a("confirm_fix", "enter", "fix", "apply selected", label="⏎", meaning="enter"),
    # v = switch to another form, as in Publishing fixes (#217: another fix variant)
    _a("fix_variant", "v", "fix", "another fix variant", meaning="view"),
    _a(
        "fix_publish",
        "D",
        "fix",
        "heal and carry through: push, PR, merge after green CI",
        meaning="carry",
    ),
    # cleanup
    _a("cleanup_toggle", "space", "cleanup", "select repo", label="space"),
    _a("cleanup_all", "A", "cleanup", "select all / none", meaning="select_all"),
    _a("cleanup_apply", "enter", "cleanup", "move to trash", label="⏎"),
    _a("cleanup_permanent", "X", "cleanup", "delete permanently", show=False),
    _a("cleanup_refresh", "ctrl+r", "cleanup", "recalculate sizes", show=False),
    # sync
    _a("sync_fetch", "f", "sync", "fetch news (fetch)"),
    _a("sync_toggle", "space", "sync", "select repo", label="space"),
    _a("sync_apply", "enter", "sync", "catch up selected (fast-forward)", label="⏎"),
    # folders
    _a("folder_add", "n", "folders", "add folder"),
    _a("folder_edit", "e", "folders", "edit folder"),
    _a("folder_delete", "d", "folders", "remove folder", meaning="remove"),
    _a("folder_toggle", "space", "folders", "enable / disable", label="space"),
    # hostings
    _a("forge_add", "n", "forges", "add hosting"),
    _a("forge_edit", "e", "forges", "edit hosting"),
    _a("forge_delete", "d", "forges", "remove hosting", meaning="remove"),
    _a("forge_test", "T", "forges", "test connection"),
    # remote repos
    _a("clone", "c", "remote", "clone repo"),
    _a("remote_view", "v", "remote", "switch: missing locally ↔ local only", meaning="view"),
    _a("remote_refresh", "ctrl+r", "remote", "reload", show=False),
    # settings
    _a(
        "settings_allow_remove",
        "d",
        "settings",
        "remove from allowlist",
        show=False,
        meaning="remove",
    ),
    # tools
    _a("tools_install", "i", "tools", "install selected"),
    _a("tools_install_all", "I", "tools", "install all"),
    _a("tools_update", "u", "tools", "update downloaded"),
    _a("tools_remove", "d", "tools", "remove downloaded", meaning="remove"),
    # export
    _a("export", "e", "export", "export report"),
    # first-run wizard
    _a("wizard_finish", "ctrl+s", "wizard", "save and scan", "finish"),
    _a("wizard_add_forge", "ctrl+n", "wizard", "add hosting", "add_forge"),
    # form dialogs (folder, hosting, clone)
    _a("dialog_save", "ctrl+s", "dialog", "save / confirm form", "save"),
)

BY_ID: dict[str, KeyAction] = {a.id: a for a in ACTIONS}

# Screens with one selected repo: a key must mean the same thing on all of them (#219).
REPO_CONTEXTS = ("dashboard", "detail", "fix", "publish")
# Deliberate exceptions (key, context): on the Dashboard P is the "problem repos only" filter
# (it does not concern the selected repo), on the Publishing fixes page it pushes the fix branch.
KEY_EXCEPTIONS: frozenset[tuple[str, str]] = frozenset({("P", "dashboard"), ("P", "publish")})
# Outside the repo screens (not checked by the test): f = fetch on Sync (there is no treatment
# there, F is the global scan + fetch and the keymap does not allow a clash with a global key).
# Transition (#219): old keys keep working for one release and show the new one in the status line.
# (context, old key, action id)
LEGACY_KEYS: tuple[tuple[str, str, str], ...] = (
    ("fix", "P", "fix_publish"),
    ("publish", "A", "publish_auto"),
    ("cleanup", "D", "cleanup_permanent"),
)

# Merged and removed actions (#32) – old names in [keys] keep working or are silently ignored.
LEGACY_IDS = {
    "dash_fix": "open_fix",
    "detail_fix": "open_fix",
    "screen_fix": "open_fix",
    "screen_detail": "open_card",
}
REMOVED_IDS: set[str] = set()

_SYMBOLS = {
    "?": "question_mark",
    "/": "slash",
    " ": "space",
    "⏎": "enter",
    "return": "enter",
    "esc": "escape",
}
_NAMED = {
    "enter",
    "escape",
    "tab",
    "space",
    "backspace",
    "delete",
    "insert",
    "home",
    "end",
    "pageup",
    "pagedown",
    "up",
    "down",
    "left",
    "right",
    "question_mark",
    "slash",
    "exclamation_mark",
    "at",
    "number_sign",
    "dollar_sign",
    "percent_sign",
    "circumflex_accent",
    "ampersand",
    "asterisk",
    "plus",
    "minus",
    "equals_sign",
    "comma",
    "full_stop",
    "colon",
    "semicolon",
    "less_than_sign",
    "greater_than_sign",
    "underscore",
    "left_square_bracket",
    "right_square_bracket",
    "left_curly_bracket",
    "right_curly_bracket",
    "vertical_line",
    "tilde",
    "grave_accent",
    "apostrophe",
    "quotation_mark",
    "backslash",
} | {f"f{i}" for i in range(1, 25)}
_KEY_RE = re.compile(r"^((ctrl|alt|shift|super|meta)\+)*([A-Za-z0-9]|[a-z_0-9]+)$")
RESERVED = {"escape"}  # Esc always means back/cancel


class KeymapError(Exception):
    """Invalid key mapping in [keys]."""


# Linux terminals send alt+digit as ESC + character and Textual 8 turns these sequences into
# macOS characters (ESC 1 → ¡ …), so alt+1 would never arrive. The binding therefore gets that
# key as well.
_ALT_ALIASES = {
    "alt+1": "inverted_exclamation_mark",
    "alt+2": "trade_mark_sign",
    "alt+3": "pound_sign",
    "alt+4": "cent_sign",
    "alt+5": "infinity",
    "alt+6": "section_sign",
    "alt+7": "pilcrow_sign",
    "alt+8": "bullet",
    "alt+9": "ª",
    "alt+0": "º",
}


def textual_keys(key: str) -> str:
    """Key for a Textual Binding / keymap: alt+digit plus the character Textual turns it into."""
    alias = _ALT_ALIASES.get(key)
    return f"{key},{alias}" if alias else key


def normalize_key(key: str) -> str:
    key = key.strip()
    key = _SYMBOLS.get(key, key)
    parts = key.split("+")
    base = parts[-1]
    base = _SYMBOLS.get(base, base)
    mods = [m.lower() for m in parts[:-1]]
    if len(base) > 1:
        base = base.lower()
    return "+".join([*sorted(mods), base])


def display_key(key: str) -> str:
    rev = {"question_mark": "?", "slash": "/", "enter": "⏎", "escape": "esc", "space": "space"}
    parts = key.split("+")
    parts[-1] = rev.get(parts[-1], parts[-1])
    return "+".join(parts)


def is_valid_key(key: str) -> bool:
    norm = normalize_key(key)
    m = _KEY_RE.match(norm)
    if not m:
        return False
    base = m.group(3)
    return len(base) == 1 or base in _NAMED


def _conflicts(ctx_a: str, ctx_b: str) -> bool:
    if ctx_a == ctx_b:
        return True
    return "global" in (ctx_a, ctx_b) or "nav" in (ctx_a, ctx_b)


def migrate_overrides(overrides: Mapping[str, str]) -> dict[str, str]:
    """Convert old action names from [keys] to current ones (the new name wins)."""
    out: dict[str, str] = {}
    for action_id, key in overrides.items():
        if action_id in REMOVED_IDS:
            continue
        new = LEGACY_IDS.get(action_id, action_id)
        if new != action_id and new in overrides:
            continue
        out.setdefault(new, key)
    return out


def build_keymap(overrides: Mapping[str, str]) -> dict[str, str]:
    """Return {action id: key} after applying the remapping. Raises KeymapError on error."""
    problems: list[str] = []
    result = {a.id: a.key for a in ACTIONS}
    for action_id, key in migrate_overrides(overrides).items():
        if action_id not in BY_ID:
            problems.append(
                "unknown action `{action_id}` (valid: {join})".format(
                    action_id=action_id, join=", ".join(sorted(BY_ID))
                )
            )
            continue
        if not isinstance(key, str) or not is_valid_key(key):
            problems.append(f"`{action_id}`: invalid key {key!r}")
            continue
        if normalize_key(key) in RESERVED:
            problems.append(f"`{action_id}`: key {key!r} is reserved (Esc = back)")
            continue
        result[action_id] = normalize_key(key)
    seen: dict[str, list[KeyAction]] = {}
    for a in ACTIONS:
        seen.setdefault(normalize_key(result[a.id]), []).append(a)
    for key, actions in sorted(seen.items()):
        for i, first in enumerate(actions):
            for second in actions[i + 1 :]:
                if any(_conflicts(a, b) for a in first.contexts for b in second.contexts):
                    problems.append(
                        f"conflict: key {display_key(key)!r} is assigned to actions `{first.id}` ({CONTEXTS[first.context]}) and `{second.id}` ({CONTEXTS[second.context]})"
                    )
    if problems:
        raise KeymapError(
            "Invalid key mapping in [keys]:\n" + "\n".join(f"  • {p}" for p in problems)
        )
    return result


def key_label(action_id: str, keymap: Mapping[str, str] | None = None) -> str:
    """How to display the action's key (respects remapping)."""
    action = BY_ID[action_id]
    key = (keymap or {}).get(action_id, action.key)
    return action.label if action.label and key == action.key else display_key(key)


def grouped(
    keymap: Mapping[str, str] | None = None, contexts: tuple[str, ...] | None = None
) -> dict[str, list[tuple[str, str]]]:
    """For help: {context: [(key, description)]} according to the current mapping.

    `contexts` limits and orders the listing (e.g. screen context, movement, global).
    """
    keymap = keymap or {a.id: a.key for a in ACTIONS}
    wanted = contexts if contexts is not None else tuple(CONTEXTS)
    out: dict[str, list[tuple[str, str]]] = {CONTEXTS[c]: [] for c in wanted}
    for a in ACTIONS:
        key = keymap.get(a.id, a.key)
        shown = a.label if a.label and key == a.key else display_key(key)
        for ctx in a.contexts:
            if ctx in wanted:
                out[CONTEXTS[ctx]].append((shown, a.description))
    return {k: v for k, v in out.items() if v}
