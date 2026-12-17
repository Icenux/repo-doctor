# git-config-risks – Risky local git settings

**Category:** Security · **Severity:** MED · **Automatic fix:** no

## What the check looks for

Reads the repository's local configuration (`.git/config`, including files from `include`) and the `.git/hooks` folder:

- **Credentials in a URL** (HIGH) – `remote.*.url`, `remote.*.pushurl` and `url.*.insteadOf` with a password or token (`https://user:password@...`, `https://<token>@...`). The message always shows the URL without the credentials.
- **Certificate verification turned off** (MED) – `http.sslVerify = false` (also an empty value `sslVerify =`), also for a specific URL (`http.<url>.sslVerify`). A setting written without `=` (`sslVerify` on its own line) means true to git and is not reported.
- **Settings that run commands** (MED) – `core.fsmonitor` with a program (the built-in `true` is fine), `core.sshCommand`, `core.pager`, `core.editor`, `core.askpass`, `core.alternateRefsCommand`, `diff.external`, filters (`filter.*.clean/smudge/process`, except the git-lfs filter), `diff.*.textconv/command`, `merge.*.driver`, `remote.*.uploadpack/receivepack` and `credential.helper` in the local configuration. Not reported: `core.editor` set to the bare name of a common editor (`vim`, `nvim`, `nano`, `emacs`, `micro`, `hx`… – exactly the name, no options, path or shell characters; `vim -c '!…'`, `sh -c …` or `./vim` are reported) and a merge driver whose value is exactly `true` (the usual `merge=ours`) or `false` – these run nothing foreign.
- **`credential.helper = store`** (MED) – passwords and tokens in plain text in `~/.git-credentials`, or with `store --file=<path>` in the given file; also for `credential.<url>.helper`.
- **`core.hooksPath`** in the local configuration (LOW) – git runs hooks from another folder.
- **Active hooks** in `.git/hooks` (LOW) – executable files without the `.sample` suffix that were not installed by repo-doctor (`repo-doctor guard`), the pre-commit framework or git-lfs. When `core.hooksPath` is set, git does not use `.git/hooks` and the check does not report it.

The values are only read through `git config --local --list`; nothing is run. The user's global configuration is not assessed. For a repository that exists only on the hosting (a cached copy), the check is skipped – it concerns a local clone.

## Why it matters

repo-doctor neutralises these settings in its own git calls, but the user's ordinary `git` uses them: `git status` runs `core.fsmonitor`, a checkout runs a filter or a `post-checkout` hook, a push runs `core.sshCommand`. A repository unpacked from someone else's archive (with `.git`), or a folder another program wrote to, can run foreign code this way. A token in a remote URL lies in plain text, ends up in backups and git shows it in error messages. Without certificate verification anyone on the network can impersonate the server and change the downloaded code.

## Steps

1. Remove the token from the URL: `git remote set-url origin https://host/owner/repo.git`, and leave signing in to a keyring credential helper (`libsecret`, `osxkeychain`) or an SSH key. Revoke the leaked token on the hosting.
2. Restore `http.sslVerify`: `git config --local --unset http.sslVerify`; for your own certificate set `http.sslCAInfo`.
3. Remove unknown settings that run commands: `git config --local --unset <key>` (or edit `.git/config` by hand).
4. Replace `credential.helper store` with a keyring and delete `~/.git-credentials`.
5. Read an unknown hook, and if you do not need it, delete it from `.git/hooks`.
6. If a setting is intentional, suppress the finding with the allowlist.
