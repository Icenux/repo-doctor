# email-exposure – Personal e-mail in a public repo's history

**Category:** Security · **Severity:** MEDIUM · **Automatic fix:** yes (local `.git/config` only)

## What the check looks for

For repositories that are **public** on the hosting (detected the same way as for `public-sensitive`) it goes through author and committer e-mails in the published history (remote-tracking branches and tags – a commit reachable only from a release is public too; at most 20,000 commits). It reports only **your** addresses:

- **certainly yours** (MEDIUM): the address from `git config --global user.email`, addresses from the `my_emails` option in the configuration, and addresses at common mail providers (Gmail, Proton, Seznam…) on commits with your name,
- **probably yours** (LOW, confidence “likely”, a separate finding “Another personal address”): an address on another domain (work, your own) that appears in the history **only** under your names.

Your names are `user.name`, the login from your hosting `noreply` address and the names on commits with your address or `noreply` address; names are compared ignoring diacritics, case and separators (`Jane Doe` = `jane-doe`). An address also used by someone with a different name (a shared team address, another contributor) is not reported. Hosting `noreply` addresses and bots (`dependabot[bot]`…) are not reported. If an address is not yours after all, add the finding to the allowlist. The e-mail is always masked in the output (`u***@user.abc`).

## Why it matters

An address in a public repo's history is available to anyone (`git log`, the hosting API) – spammers collect it and it can be linked to your other accounts.

## What the treatment does

1. Writes the hosting's noreply address to `user.email` in this repo's `.git/config`; it commits nothing and does not change history.

## What is left to you

1. Older commits still contain the address – repo-doctor does not rewrite history (the steps are below). When rewriting, put every reported address in the map, not only the one from `user.email`.

## Steps

1. Turn on e-mail privacy on the hosting and use the `noreply` address: GitHub → Settings → Emails → *Keep my email addresses private* (address `ID+login@users.noreply.github.com`), GitLab → Preferences → *Commit email* → private, Gitea/Forgejo → Settings → *Hide email address*.
2. Use it for new commits: `git config --global user.email <noreply-address>` (everywhere), or only in this repo through the fix – repo-doctor writes `user.email` to `.git/config` and commits nothing.
3. The old history can be rewritten (`git filter-repo --mailmap map.txt` and a force push), but **it breaks forks, other people's clones and links to commits**. repo-doctor never does this on its own; consider whether it is worth it.
