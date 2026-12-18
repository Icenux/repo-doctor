# forge-security-alerts – Open security alerts

**Category:** Hosting · **Severity:** HIGH (secret scanning), MED (Dependabot, code scanning) · **Automatic fix:** no

## What the check looks for

The number of open Dependabot, secret scanning and code scanning alerts on GitHub (if the token has access to them). A repo without a code scanning analysis, or a token without the permission, skips that part. When the API answers that alerts are turned off for the repo, the check is skipped with that reason (not “the token lacks permission”); the fact that they are off is reported by `forge-security-features`. Other hostings do not provide alerts through the API – the check is skipped.

## Why it matters

The hosting has already found the problem; an unresolved alert is a known hole.

## Steps

1. Go through the alerts on the hosting's website and resolve them (update the dependency, rotate the secret, fix the code).
