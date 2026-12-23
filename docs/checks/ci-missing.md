# ci-missing – No CI

**Category:** Maintenance · **Severity:** LOW · **Automatic fix:** yes

## What the check looks for

Looks for `.github/workflows/`, `.gitlab-ci.yml`, `.forgejo/workflows/`, `.gitea/workflows/`, Woodpecker, Drone, CircleCI, Travis and a Jenkinsfile.

## Why it matters

Without CI, bugs and regressions reach the main branch unnoticed.

## What the treatment does

1. Adds `.github/workflows/ci.yml` with lint and tests for the detected language; the actions are pinned to a commit SHA.

## What is left to you

1. Check the lint and test commands – CI runs after the branch is pushed.

## Steps

1. The fix (`f`) adds `.github/workflows/ci.yml` for the detected ecosystem (lint + tests).
2. For Forgejo/Gitea Actions, move the file to `.forgejo/workflows/`.
