# no-remote – Repo without a remote (no backup)

**Category:** Git state · **Severity:** MED from 20 commits, otherwise LOW · **Automatic fix:** no

## What the check looks for

A repository with at least one commit has no remote. A repository with fewer than 20 commits (a new project, an experiment) is reported as LOW, a larger one as MED – the more work, the bigger the loss when the disk fails.

## Why it matters

Without a remote there is no backup outside this disk.

## Steps

1. Create a repo on a hosting and add the remote: `git remote add origin <url>` and `git push -u origin main`.
