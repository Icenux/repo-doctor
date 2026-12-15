# forge-security-features – Disabled hosting security features

**Category:** Hosting · **Severity:** MED (Dependabot alerts, secret scanning), LOW (push protection) · **Automatic fix:** no

## What the check looks for

On GitHub it finds out whether the repo has enabled:

- Dependabot alerts (vulnerable dependencies),
- secret scanning and push protection – only for public repos where they are free (for private repos it is the paid GitHub Advanced Security and it is not reported).

Only a repo admin can see the settings; with a token without these rights the check is skipped with a reason. Gitea, Forgejo and GitLab (free) do not offer these features through the API – the check is skipped.

## Why it matters

Disabled features mean you will not learn about a vulnerable dependency or a leaked token, even though the hosting can find them for free. Push protection stops a push with a secret before it gets into the history.

## Steps

1. Settings → Code security (Security & analysis) on GitHub.
2. Enable Dependabot alerts, Secret scanning and Push protection.
