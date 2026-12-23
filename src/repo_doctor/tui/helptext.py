"""Help texts in the TUI: a page for each screen (keys = `keymap.CONTEXTS`) and a general part.

Shortcuts in the help are taken from `keymap` (single source of truth); only the explanatory
texts are here.
"""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class Page:
    """Help for one screen: what it is for and how to work with it."""

    intro: str
    points: tuple[str, ...] = ()


# Content of the "All" tab: (heading, paragraphs)
GENERAL: tuple[tuple[str, tuple[str, ...]], ...] = (
    (
        "What repo-doctor is",
        (
            "repo-doctor goes through your git repositories, finds security and hygiene problems and can safely prepare fixes. It is fully keyboard-driven; the mouse is optional.",
        ),
    ),
    (
        "Typical workflow",
        (
            "1. A scan (R) goes through all repos in the watched folders (1).",
            "2. The Dashboard sorts repos by finding severity; ⏎ opens the repo card with an explanation and steps for each finding.",
            "3. Healing (f) prepares fixes in a new branch; nothing is sent out.",
            "4. On the repo card you push the fix branch, open a PR/MR and merge it once CI is green – each step separately and after confirmation.",
            "5. Cleanup (6) and synchronization (7) take care of disk space and up-to-date repos.",
        ),
    ),
    (
        "Screens",
        (
            "The top bar shows numbered tabs: 0 dashboard · 1 folders · 2 hostings · 3 remote repos · 6 cleanup · 7 sync · 5 export · 4 settings · 8 tools. The active one is highlighted; on the right are the connection state and the scan time.",
            "Below it are breadcrumbs (Dashboard › repo › Treatment) and, for a repo, its progress scan → treatment → push → PR → CI → merge; the Dashboard shows a “What now” line instead.",
            "Above the keys is a status line with the result of the last action and the scan progress; pop-up messages are kept only for errors. At the bottom left are the screen's actions (the main one highlighted), on the right always esc back, ? help and ctrl+p commands.",
            "The Dashboard (triage) is the home screen; 0, q or Esc take you back to it. On every screen, ? shows help for that screen only.",
            "Up to 130 columns the Next step column shows only the key and the first word, and the list hides Activity first, then Hosting and last Visibility. Below about 110 columns the tabs get shorter, below 100 only their numbers remain, the left panel disappears and the preview shows only What to do; below 80 columns a message asks for a wider window.",
        ),
    ),
    (
        "Terms",
        (
            "▲ HIGH / ◆ MED / ● LOW – finding severity; the repo score is derived from them.",
            "Finding confidence – certain / likely / guess; a guess (e.g. an example key in the docs) deducts points but does not put the repo into the HIGH band (1–39).",
            "The allowlist (a on the card) hides a finding you accept as intended; you can remove it in Settings (4).",
            "Offline mode (O) turns off network checks (OSV, registries, hosting APIs); R starts a new scan.",
            "Trash – cleanup (6) moves things to the trash; only an explicit X after confirmation deletes permanently.",
            "Synchronization (7) only fast-forwards and never overwrites local work.",
        ),
    ),
    (
        "Security",
        (
            "Scanning only reads. Anything that changes files, repos or hosting has a preview and a confirmation that defaults to “Cancel”. Push is never forced, and merging on the hosting service happens only once CI is green.",
        ),
    ),
    (
        "Settings and tips",
        (
            'Shortcuts can be remapped in config.toml, section [keys] (action = "key"); Ctrl+P opens the command palette with all actions and repo search by name.',
            "Esc = back / close dialog · ⏎ = open or confirm · ctrl+s = save the form.",
        ),
    ),
)

PAGES: dict[str, Page] = {
    "dashboard": Page(
        "Dashboard: all repositories sorted by finding severity (triage). Work starts and ends here.",
        (
            "R scans all repositories, r only the selected one; x cancels a running scan.",
            "⏎ opens the repo card with findings, f goes straight to treatment (fixes), p to publishing fixes of the selected repo.",
            "The Next step column says what moves the repo forward most: treatment and how many fixes it does by itself, secrets to replace by hand, a branch waiting for push or a PR waiting for CI.",
            "The preview at the bottom shows on the left why the repo has its score (findings marked ✓ treat or manual), on the right what to do and the repo's progress scan → treatment → push → PR → CI → merge. v hides the preview (the list gets its rows) and shows it again; the choice is remembered.",
            "/ searches repos by name, P keeps only problem repos, alt+1/2/3 filter by severity; how many repos the filter hid is written under the list.",
            "The cursor skips group headers; z collapses the group of the selected repo, z or ⏎ on a collapsed header expands it. alt+g switches the grouping (triage / folder / hosting).",
            "S sorts by column, s reverses the order.",
            "The HIGH / MED / LOW / NO FINDINGS groups sort repos by their most severe finding; inside a group repos go by score. A HIGH finding with the confidence guess counts as MED: the repo is in the MED group and has a question mark in the ▲ column (1?). The ▲ HIGH filter in the left panel counts the same way, so it shows the same repos as the HIGH group.",
            "i ignores the selected repo: it turns grey and moves to the Ignored group below No findings in triage. Display only – the repo is still scanned; i again undoes it.",
            "The Running and waiting block at the top of the left panel shows running fixes, failed CI, branches and PRs waiting for the next step and unread treatment results; ⏎ opens Publishing fixes of that repo, N marks everything as read. In a narrower terminal it is on the right of the status line.",
        ),
    ),
    "detail": Page(
        "Repo card: findings by what to do with them on the left, the diagnosis of the selected finding on the right.",
        (
            "Header: the score and what it lost points for, branch, remote and visibility; CI, branch protection, alerts and open PRs from the hosting.",
            "Findings are in the groups Treatment fixes (f), By hand (o opens the file), Hosting settings (w opens the web) and To review (a hides); alt+g groups them by category.",
            "j/k select a finding; on the right is why it matters, what the treatment does and what is left to you.",
            "a hides the finding in the allowlist, o opens the file in an editor, w opens the repo on the web, y copies the path.",
            "Hidden findings are greyed out in the collapsed Hidden (allowlist) group at the end of the list; a restores the selected hidden finding.",
            "p opens the Publishing fixes page: push, PR/MR, merge and CI state of the fix branch.",
        ),
    ),
    "publish": Page(
        "Publishing fixes: where the fix branch is on its way out – push, PR/MR, CI and merge in one place.",
        (
            "At the top is the branch path as five cards: Push, PR, CI, Merge and Sync. Each has a state, details and a key; the current step is highlighted.",
            "On the right is Next step (what to do now, what happens if CI fails and how not to wait) and the timeline What has happened.",
            "P pushes the branch, C creates the PR/MR, M merges it – each step separately and with confirmation (default Cancel).",
            "After the merge on the hosting, Sync (7) pulls the default branch; it also restores files the fix stopped tracking.",
            "Merging is only possible once CI has finished green; while it runs the page refreshes itself, ctrl+r reloads the state right away.",
            "L moves the default branch locally (fast-forward only), U then pushes it to the remote.",
            "v switches the table of checks to the CI progress: a job graph like GitHub Actions (✓ passed, ✗ failed, spinning circle running, ○ waiting, ⊘ skipped).",
            "In the progress view arrows or j/k select a job, ⏎ expands its steps, w opens the job on the web; in the table ⏎ expands the job steps right below it.",
            "w outside the progress view opens the PR/MR on the web.",
            "D carries the branch through in the background: the missing push and PR, waiting for CI and, after green CI, the merge. If CI fails it stops and tells you in Running and waiting.",
        ),
    ),
    "fix": Page(
        "Healing: pick fixes and preview the changes before anything happens.",
        (
            "space selects or deselects a fix, A selects all or none; the change preview (diff) is on the right.",
            "Each fix shows what it does, how many commits and files, and what is left by hand; fixes of the same file are merged into one. v switches to another fix variant.",
            "Below the prescription is “Cannot be fixed automatically” with the reason and the “What happens” block: branch, commits, files and two ways on.",
            "⏎ applies the selected fixes only after confirmation. Changes are made only in a new branch.",
            "Nothing is pushed – sending is a separate step on the repo card.",
            "D heals the selected fixes and carries them through in the background: push, PR, waiting for CI and, after green CI, merge; progress is in Running and waiting on the Dashboard.",
        ),
    ),
    "folders": Page(
        "Folders where repo-doctor looks for repositories.",
        (
            "n adds a folder, e edits it, d removes it (files on disk are not deleted).",
            "space turns a folder off or on temporarily; start a new scan (R) after changing it.",
        ),
    ),
    "forges": Page(
        "Hosting services (GitHub, GitLab, Codeberg, Forgejo…) that CI, PR and alert data is read from.",
        (
            "n adds a hosting service, e edits it, d removes it.",
            "T tests the connection; a hosting outage blocks nothing, the checks are just marked unavailable.",
            "The token is stored according to the chosen source (variable, command, keyring), never in reports.",
        ),
    ),
    "remote": Page(
        "Repositories on the hosting service that you do not have locally, and the other way round.",
        (
            "v switches the view “missing locally” ↔ “local only”.",
            "c clones the selected repo into the chosen folder after confirmation; an existing folder is never overwritten.",
            "ctrl+r reloads the list.",
        ),
    ),
    "settings": Page(
        "Application settings; changes are saved immediately.",
        (
            "Scheduled scan (daily / weekly) and a notification test.",
            "Scan on start.",
            "MCP server: what the AI assistant may do (scope, network, individual writes) and a ready-made connection for Claude.",
            "List of hidden findings (allowlist): d removes the selected item.",
        ),
    ),
    "tools": Page(
        "Optional external tools (e.g. gitleaks) that the checks can use.",
        (
            "i installs the selected tool, I all missing ones.",
            "u updates downloaded tools, d removes the selected one.",
        ),
    ),
    "export": Page(
        "Export the scan result to a file.",
        (
            "Choose a format (Markdown, JSON, HTML) and a path; e saves the report.",
            "JSON has a stable, versioned schema for scripts and CI.",
        ),
    ),
    "cleanup": Page(
        "Disk cleanup: regenerable folders (node_modules, .venv, target…) in repos.",
        (
            "space selects a repo, A selects all or none; you see how much space will be freed.",
            "⏎ moves the selection to the trash after confirmation (recoverable).",
            "X deletes permanently – only after explicit confirmation.",
        ),
    ),
    "sync": Page(
        "Synchronization: catching repositories up with their remote.",
        (
            "f fetches updates and shows which repos are behind.",
            "space selects a repo, ⏎ catches up the selected ones after confirmation.",
            "Only fast-forward is used; repos with local changes or a diverged branch are skipped.",
        ),
    ),
    "wizard": Page(
        "First-run wizard: choose folders and optionally a hosting service.",
        (
            "The chosen folders are saved to the configuration and scanned right away.",
            "ctrl+s saves and starts a scan, ctrl+n adds a hosting service, Esc skips the wizard.",
        ),
    ),
    "dialog": Page(
        "Form dialog (folder, hosting service, clone).",
        (
            "tab moves between fields; in a path field it accepts the suggestion.",
            "ctrl+s saves the form, Esc closes it without saving.",
        ),
    ),
    "allow": Page(
        "Hiding a finding (a on the repo card): choose why you hide it with one key.",
        (
            "The reason type is stored with the exception in config.toml; an own reason is typed as text, Esc hides nothing.",
            "Settings (4) and the repo-doctor config allowlist command show which checks you hide most often as false positives – from config.toml only, nothing is sent.",
        ),
    ),
    "hidden": Page(
        "Hidden findings of a repo (h on the repo card): what is hidden by the allowlist, when and why.",
        (
            "Hidden findings are not counted in the score; the repo is still scanned and they stay listed here.",
            "a returns the selected finding to the findings (removes its entry from config.toml) and the score is recalculated.",
            "Entries hidden before the date was recorded show “not recorded”; an entry whose finding is no longer found can be removed the same way.",
        ),
    ),
}
