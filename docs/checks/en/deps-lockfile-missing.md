# deps-lockfile-missing – No lockfile

**Category:** Security · **Severity:** MED · **Automatic fix:** no

## What the check looks for

A manifest declares dependencies (`pyproject.toml`, `package.json`, an application's `Cargo.toml`, `go.mod`, `Pipfile`, `composer.json` with `"type": "project"`, a `Gemfile` without a `*.gemspec` next to it, `pubspec.yaml` with `publish_to: none`), but there is no lockfile next to it (`uv.lock`/`poetry.lock`, `package-lock.json`/`yarn.lock`/`pnpm-lock.yaml`/`bun.lock`, `Cargo.lock`, `go.sum`, `Pipfile.lock`, `composer.lock`, `Gemfile.lock`, `pubspec.lock`).

Libraries (Composer with a type other than `project`, gems, Dart packages) do not have to commit a lockfile, so they are not reported. Gradle, Maven and NuGet make locking optional (`gradle.lockfile`, `packages.lock.json`) – a missing lock is not reported there, but when it is in the repo its dependencies are checked.

## Why it matters

Without a lockfile every install may pull different versions – the build is not reproducible and vulnerabilities cannot be checked reliably.

## Steps

1. Generate a lockfile (`uv lock`, `npm install`, `cargo generate-lockfile`, `go mod tidy`, `pipenv lock`, `composer update --lock`, `bundle lock`, `dart pub get`).
2. Commit it and install exactly from it in CI (`uv sync --locked`, `npm ci`).
