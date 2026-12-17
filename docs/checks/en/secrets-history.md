# secrets-history – Secrets in commit history

**Category:** Security · **Severity:** HIGH · **Automatic fix:** no

## What the check looks for

Goes through the whole history (`git log --all -p`) and scans added lines with the same rules as `secrets-tree` (including notebooks and HAR recordings). The finding shows the commit that added the secret. The confidence (certain / likely / guess) and the “(looks like an example)” note follow the same rules as in `secrets-tree`. Besides branches and tags it also searches places where secrets easily end up and do not go away on their own:

- **commit messages and tag annotations**,
- **all stashes** (`stash@{0}`, `stash@{1}`…) including working tree changes, the index and untracked files saved with `git stash -u`,
- **commits outside branches**: in the reflog (after `commit --amend`, `reset`, a deleted branch) and completely unreachable ones (`git fsck --unreachable`). A push does not carry them to the hosting, but they stay in `.git` and in backups of the whole folder.

Stashes, the reflog and unreachable commits only concern a local clone; they are not searched for a repo copied from the hosting only. With `gitleaks` installed it goes through branches and tags, the rest (messages, tags, stashes, commits outside branches) is handled by the built-in scanner; a stash is therefore reported as a stash even with `gitleaks`, not as a commit from a branch. Rules gitleaks lacks (a password in a connection string, `.npmrc` with a token, Docker `auth`) are not searched in branch history with `gitleaks` – it would mean a second pass over the whole history; in the current files `secrets-tree` adds them. Pull request refs on the hosting (`refs/pull/*`, `refs/merge-requests/*`) are not downloaded; they are searched only if they are already in your clone (`git fetch origin '+refs/pull/*:refs/remotes/origin/pr/*'`). On huge repositories the scan stops after the time limit (`limits.history_timeout_s`) with a `scan-incomplete` finding. Obviously made-up values are hidden the same way as in `secrets-tree` (option `hide_fake_secrets`).

A secret that is also in the current files with the same fingerprint is reported only by `secrets-tree` – its finding has the field `in_history_since` with the commit that added the secret. One secret thus counts once in the report and in the score. The allowlist still applies: if you hide the finding in the tree, the history finding shows up again.

## Why it matters

The key stays in history even after the file is deleted. Anyone who clones the repo gets the key. It cannot be fixed automatically – rewriting history is always your decision.

## Steps

1. Revoke the key right away and generate a new one (always rotate).
2. Remove it from history: `git filter-repo --path config/prod.env --invert-paths` (or `--replace-text`). In a commit message use `--replace-message`. In a stash `git stash drop stash@{N}`; commits outside branches are removed by `git reflog expire --expire=now --all && git gc --prune=now`.
3. Force push and let any collaborators know (they must clone again).
4. Add the file to `.gitignore` (the `gitignore-incomplete` / `env-committed` fix prepares that).

## Note

Cannot be fixed automatically: rewriting history is always your decision.
