# tests-not-in-ci – Tests exist but CI does not run them

**Category:** Maintenance · **Severity:** LOW · **Automatic fix:** no

## What the check looks for

Applies when the repository has both tests and a CI configuration (`.github/workflows`, `.forgejo/workflows`, `.gitea/workflows`, `.gitlab-ci.yml`, `.woodpecker*`, `.circleci`, `Jenkinsfile`, `.travis.yml`...) but none of the CI files contains a command that runs the tests (`pytest`, `tox`, `npm test`, `cargo test`, `go test`, `make test`, `gradle`, `mvn` and the like). CI files composed of others (`uses: ./...`, `include:`, `extends:`) or unreadable ones are not guessed at.

Tests run indirectly are traced through task runner files – only by reading them, nothing is executed:

- `make target` (also `$(MAKE)`, `-C dir`, `-f file`, the default target, target prerequisites and `include`) – a target in the Makefile,
- `npm run script`, `npm test`, `pnpm`/`yarn`/`bun` `script` (including `pre`/`post` scripts) – `scripts` in `package.json`,
- `just recipe` (also the default recipe, dependencies and `alias`) – the `justfile`.

If the call leads (directly or through further targets) to a test command, CI runs the tests. `tox` and `nox` count as running tests directly and inside a target or script too. Nesting depth (6), number of steps (300) and file size (256 kB) are limited, a line longer than 4096 characters (also one joined from `\` continuations) is not read; when CI runs the runner from a subfolder (`working-directory`), runner files down to depth 3 are tried. A Makefile with tests is not enough: CI must actually call the target that runs them.

## Why it matters

Tests that CI does not run eventually stop passing and nobody notices. A green badge then merely claims everything is fine.

## Steps

1. Add a test step to the CI configuration (e.g. `pytest`, `npm test`).
2. If you use a custom script or tool this check does not recognize, add the finding to the allowlist.
3. Verify that CI really runs and is green (the `forge-ci-failing` check).
