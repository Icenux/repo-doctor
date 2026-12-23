# forge-access – Repo access: deploy keys, webhooks, collaborators

**Category:** Hosting · **Severity:** MED (deploy key with write access, webhook over http or without certificate verification), LOW (webhook without a secret, outside collaborators) · **Automatic fix:** no

## What the check looks for

- deploy keys with write (push) access,
- active webhooks that send data over `http`, do not verify the certificate or have no secret (GitHub; Gitea/Forgejo and GitLab do not reveal the secret through the API, certificate verification is reported only for GitLab),
- outside collaborators with write or admin access (GitHub – people outside the organization, for a personal repo everyone invited).

Only the scheme and host of a webhook URL are stored and shown – the path and parameters may contain secrets. Only a repo admin (GitLab: maintainer) can see these settings; with a token without these rights the check is skipped with a reason.

## Why it matters

A deploy key with write access is a permanent push access that belongs to no person – after a leak (e.g. from a server) the code can be overwritten. A webhook over `http` or without certificate verification sends repo and event content readably to anyone on the way; without a secret the receiver cannot tell a forged request. A forgotten collaborator with write access is an extra access nobody watches any more.

## Steps

1. Repo settings → Deploy keys: remove write access from keys that only pull, delete unused ones.
2. Webhooks: switch the URL to `https`, enable certificate verification and set a secret.
3. Collaborators: remove people who no longer need access, give the others the lowest permission they need.
