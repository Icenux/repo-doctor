# forge-actions-settings – Risky GitHub Actions settings

**Category:** Hosting · **Severity:** MED (token permissions, PR approval), LOW (fork runs) · **Automatic fix:** no

## What the check looks for

For a repo with workflows in `.github/workflows/` it reads the Actions settings on GitHub:

- `GITHUB_TOKEN` has write permission by default (Workflow permissions: Read and write),
- workflows may approve pull requests (Allow GitHub Actions to create and approve pull requests),
- for a public repo: runs from forks need approval only for brand new GitHub accounts (the weakest option).

Only a repo admin can see the settings; with a token without these rights the check is skipped with a reason. Other hostings do not offer these settings through the API.

## Why it matters

A workflow without `permissions:` gets a token with write access – a vulnerable or compromised action can then change the code, tags and releases. A workflow that approves PRs bypasses required review. Weak approval of fork runs executes foreign code from a PR without review once the attacker has an older account.

## Steps

1. Settings → Actions → General.
2. Workflow permissions: "Read repository contents and packages permissions", turn off PR approval by Actions.
3. For a public repo choose "Require approval for first-time contributors" or "for all outside collaborators".
4. Workflows that need write access get it explicitly through `permissions:`.
