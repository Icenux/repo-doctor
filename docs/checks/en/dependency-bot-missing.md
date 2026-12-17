# dependency-bot-missing – No automated dependency updates

**Category:** Maintenance · **Severity:** LOW · **Automatic fix:** yes

## What the check looks for

Applies to repositories that have at least one remote and a dependency manifest (`pyproject.toml`, `requirements*.txt`, `Pipfile`, `package.json`, `Cargo.toml`, `go.mod`, `composer.json`, `Gemfile`, `pom.xml`, `build.gradle(.kts)`, `libs.versions.toml`, `*.csproj`, `packages.lock.json`, `pubspec.yaml`, `Dockerfile`) but neither `.github/dependabot.yml` nor a Renovate configuration (`renovate.json`, `.renovaterc`, `.github/renovate.json`, a `renovate` key in `package.json`).

## Why it matters

Without a bot dependencies and base images are updated only when somebody remembers. Security fixes then reach the project months or years late.

## What the treatment does

1. On GitHub it adds `.github/dependabot.yml` for the ecosystems found, elsewhere `renovate.json`.

## What is left to you

1. Renovate has to run on the hosting (the app, a runner or your own instance) – the file only sets the rules.

## Steps

1. GitHub: add `.github/dependabot.yml` (ecosystems `pip`/`npm`/`cargo`/`gomod`/`docker`/`github-actions`).
2. Forgejo, GitLab and others: run Renovate and add `renovate.json`.
3. Set up groups and a weekly schedule so the PRs do not flood you.
4. The fix (`f`, `repo-doctor fix`) adds `.github/dependabot.yml` for a repo on GitHub, with ecosystems from the manifests in the repo (up to 10 directories, `uv` instead of `pip` where there is `uv.lock`, and `github-actions`), elsewhere `renovate.json` with `config:recommended` (Renovate has to run on the host).
