# secrets-history – Secrets in commit history

**Category:** Security · **Severity:** HIGH · **Automatic fix:** no

## What the check looks for

Goes through the whole history (`git log --all -p`) and scans added lines with the same rules as `secrets-tree` (including notebooks and HAR recordings). The finding shows the commit that added the secret. The confidence (certain / likely / guess) and the “(looks like an example)” note follow the same rules as in `secrets-tree`. Besides branches and tags it also searches places where secrets easily end up and do not go away on their own:

- **commit messages and tag annotations**,
- **all stashes** (`stash@{0}`, `stash@{1}`…) including working tree changes, the index and untracked files saved with `git stash -u`, and the last stash after the reflog was cleared (`refs/stash`),
- **commits outside branches**: in the reflog (after `commit --amend`, `reset`, a deleted branch) and completely unreachable ones (`git fsck --unreachable`) including their messages and dropped stashes. A push does not carry them to the hosting, but they stay in `.git` and in backups of the whole folder.

Stashes, the reflog and unreachable commits only concern a local clone; they are not searched for a repo copied from the hosting only. The built-in scanner always goes through everything, so its rules apply the same way with and without `gitleaks`. An installed `gitleaks` additionally goes through branches and tags and only adds findings the built-in scanner does not have (as in `secrets-tree`); a stash is reported as a stash even with it, not as a commit from a branch. The `repo-doctor:allow` marker also applies to gitleaks findings in the history: the line is read from the commit in which gitleaks found it. Both scanners together have to fit into the time limit. Pull request refs on the hosting (`refs/pull/*`, `refs/merge-requests/*`) are not downloaded; they are searched only if they are already in your clone (`git fetch origin '+refs/pull/*:refs/remotes/origin/pr/*'`). On huge repositories the scan stops after the time limit (`limits.history_timeout_s`) with a `scan-incomplete` finding. Obviously made-up values are hidden the same way as in `secrets-tree` (option `hide_fake_secrets`).

A secret that is also in the current files with the same fingerprint is reported only by `secrets-tree` – its finding has the field `in_history_since` with the commit that added the secret. One secret thus counts once in the report and in the score. The allowlist still applies: if you hide the finding in the tree, the history finding shows up again.

Checking whether a token still works (#258) is optional and off by default. It runs only on request for one finding – the `t` key on the repo card or `repo-doctor verify-token <repo> --finding <fingerprint>` – after a preview that names the exact host and a confirmation whose default is “Cancel”. It never runs during a scan, a scheduled scan, in `guard` (pre-push) or through the MCP server, and it is refused in offline mode. The token leaves the machine only towards the provider's official API that its format identifies, in a single read-only “who am I” request: GitHub (`api.github.com/user`; a GitHub App installation token `ghs_`, including `GITHUB_TOKEN` from Actions, may not call `/user`, so it goes to `api.github.com/rate_limit` – the answer holds only request counts, no repository or account data, and it is **live** only with an authenticated limit, since the endpoint also answers 200 without authentication), GitLab (`gitlab.com/api/v4/personal_access_tokens/self`), npm (`registry.npmjs.org/-/whoami`), Slack (`slack.com/api/auth.test`), Hugging Face (`huggingface.co/api/whoami-v2`), DigitalOcean (`api.digitalocean.com/v2/account`) and Stripe (`api.stripe.com/v1/account`). Only over https, without redirects, without proxies from the environment, with a 10 s limit and no retries. The token goes only to a provider that may have issued it. A GitLab token (`glpat-`) goes to gitlab.com only when the repo has a remote on gitlab.com (the whole host is compared, `gitlab.com.evil.example` or `notgitlab.com` do not count), and to a self-hosted instance only when you have it configured in repo-doctor as a gitlab hosting with an https address and the repo's remote is on the same host. In every other case (a remote on another host, no remote, an unreadable remote, remotes on two instances) verification is refused: nothing is sent and the dialog only explains why, without a send button – check the token by hand on your instance. A GitHub token goes to api.github.com unless the repo has a remote on a GitHub Enterprise from the configuration (a github hosting other than github.com); GitHub Enterprise Server issues the same token formats, so with such a remote verification is refused. PyPI, AWS and the other kinds have no read-only request that would check the token and are not verified. The token value is read from the working tree or the commit at the moment of the action, kept only in memory and never written anywhere; only the verdict is kept from the response. The verdict is cautious: **live** raises the finding's confidence to certain, **not live** is information only – the finding stays and its severity is not lowered, because a rejection can also mean rate limiting, an IP allowlist or a token for another instance; a network error, a timeout or an unexpected answer is **cannot verify**. Rotation is needed either way.

## Why it matters

The key stays in history even after the file is deleted. Anyone who clones the repo gets the key. It cannot be fixed automatically – rewriting history is always your decision.

## Steps

1. Revoke the key right away and generate a new one (always rotate).
2. Remove it from history: `git filter-repo --path config/prod.env --invert-paths` (or `--replace-text`). In a commit message use `--replace-message`. In a stash `git stash drop stash@{N}`; commits outside branches are removed by `git reflog expire --expire=now --all && git gc --prune=now`.
3. Force push and let any collaborators know (they must clone again).
4. Add the file to `.gitignore` (the `gitignore-incomplete` / `env-committed` fix prepares that).

## Note

Cannot be fixed automatically: rewriting history is always your decision.
