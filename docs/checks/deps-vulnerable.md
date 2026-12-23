# deps-vulnerable – Vulnerable dependencies

**Category:** Security · **Severity:** HIGH (by severity from OSV) · **Automatic fix:** yes (`uv.lock`, `package-lock.json`)

## What the check looks for

Parses lockfiles (`uv.lock`, `poetry.lock`, `requirements*.txt`, `*-requirements.txt` and files in a `requirements/` folder with `==`, `pyproject.toml` with a pin, `package-lock.json`, `pnpm-lock.yaml`, `yarn.lock`, `bun.lock`, `Pipfile.lock`, `pdm.lock`, `Cargo.lock`, `go.sum`, `composer.lock`, `Gemfile.lock`, `packages.lock.json` (NuGet), `pubspec.lock`, `gradle.lockfile`, `gradle/libs.versions.toml` – also with a version written as a table `{ strictly = "…" }`, `require` or `prefer`, in the library and in `[versions]` – and `pom.xml` with a fixed version – also through `${property}` from `<properties>`) and GitHub Actions used in workflows (`.github/workflows/`, `.forgejo/workflows/`, `.gitea/workflows/` – version from the tag `@v4.1.0`, or from the comment `@<sha> # v4.1.0`) and queries **OSV.dev** in batches (`/v1/querybatch`, no key). OSV ecosystems: PyPI, npm, crates.io, Go, Packagist, Maven, RubyGems, NuGet and Pub. Malicious package records (`MAL-…`) are always HIGH, even when OSV states a lower severity or the details cannot be fetched. Packages from git, local paths and branches (`dev-main`) are not checked. Severity comes from the database (GHSA: CRITICAL/HIGH → HIGH, MODERATE → MED, LOW → LOW). OSV does not compare versions for actions, so repo-doctor evaluates the affected ranges itself: a series tag (`@v45`) points to the latest release of that series and is reported only when no fix was released within the series (the `tj-actions/changed-files` case). For Maven the fixed version is compared by Maven's rules, so repo-doctor finds it also for versions with a qualifier (`31.0-jre`, `5.3.0.RELEASE`, `2.0-rc1`). Skipped in offline mode. Results are cached.

The finding message says whether the vulnerable package is a **direct or transitive** dependency and whether it is **runtime or development-only** (e.g. `qs 6.9.0 (npm, transitive, runtime): GHSA-…`); the same is in the finding data (`relation`: `direct` / `transitive` / `unknown`, `scope`: `runtime` / `dev` / `unknown`, `osv_severity`). Where neither the lockfile nor the manifest tells, it says "unknown" – repo-doctor does not guess:

- **direct / transitive** – direct dependencies come from the manifest (`package.json`, `pyproject.toml`, `Pipfile`, `composer.json`, `Cargo.toml`, `go.mod` without `// indirect`, `Gemfile.lock`, `pubspec.lock`, `packages.lock.json`). Other packages of the same ecosystem are transitive, and so is a package in `package-lock.json` nested in another package's `node_modules` (even when it has the name of a direct dependency). Without a manifest, and always for Maven and Gradle (`build.gradle` is not read), it is unknown.
- **runtime / development** – `package-lock.json` (the `dev` flag; `devOptional` counts as runtime), `uv.lock` (graph walk: whatever is reached from the project's `dependencies` and extras is runtime, whatever only from `dev-dependencies` is development), `poetry.lock` and `pdm.lock` (`groups`, older `category`), `Pipfile.lock` (`default` / `develop`), `composer.lock` (`packages` / `packages-dev`) and `pubspec.lock` (`direct main` / `direct dev`). For a direct dependency with no information in the lockfile the manifest decides (`devDependencies`, `dependency-groups`, `requirements-dev.txt`). A package that is development-only in one lockfile and runtime in another is runtime.

A vulnerability in a **development-only** dependency is **one level lower** than in OSV (HIGH → MED, MED → LOW; direct and transitive alike) and the message says so ("severity one level lower (HIGH in OSV)") – it does not reach production. A transitive runtime dependency and one whose use is unknown keep the OSV severity: a hole in a library that runs in production is just as exploitable whether it came in directly or through another package. Malicious packages (`MAL-…`) always stay HIGH, even when they are development-only. GitHub Actions are not classified this way.

## Automatic fix

In the fix screen (`f`) repo-doctor rewrites a vulnerable dependency in the lockfile to the **lowest fixed version** (per OSV) and stores the result on a new branch. You need neither `uv`, `npm` nor any other program: it takes the version, link and checksum from the PyPI and npm registries itself and edits the lockfile in pure Python. Supported: `uv.lock` and `package-lock.json` (lockfileVersion 3).

The rewrite is deliberately careful and changes only the version of one package. The offer **does not appear** (the manual steps below remain) when the dependency tree would have to be resolved again: the new version has different dependencies, another package forbids it (e.g. `idna<3.5`), the package is not from a public registry, the lockfile has unusual formatting or environment restrictions, or the fixed version changes install scripts. For `uv.lock` the output is also checked against the old version of the same package, so nothing is written that cannot be reproduced exactly. Run the project's tests after merging. `Cargo.lock`, `go.sum`, `yarn.lock`, `pnpm-lock.yaml` and `poetry.lock` are still manual.

## Why it matters

Known vulnerabilities have public exploits; updating is usually the cheapest defence.

## What the treatment does

1. In `uv.lock` and `package-lock.json` it raises vulnerable packages to the nearest fixed version from the registry metadata (without running `uv` or `npm`).

## What is left to you

1. Update the other ecosystems and the packages the treatment does not raise (the fixed version does not match the range in the manifest) by hand, following the steps.
2. Run the tests after the merge – a new version may change behaviour.

## Steps

1. Look up the vulnerability ID (GHSA/CVE/PYSEC) and find the fixed version.
2. Update the dependency. For `uv.lock` and `package-lock.json` the fix screen (`f`) does it; for the others, and where the fix does not help, do it manually (`uv lock --upgrade-package X`, `npm update X`, `cargo update -p X`, `go get X@latest`, `composer update X`, `bundle update X`, `dotnet add package X`, `dart pub upgrade X`, in Gradle/Maven a new version in `libs.versions.toml` / `pom.xml` and `./gradlew dependencies --write-locks`).
3. For an action in a workflow, move to a fixed version and pin it to a commit SHA (see `ci-security`); remove a compromised action and check the run logs for leaked secrets – then rotate them.
4. If you cannot update, assess the impact and add the finding to the allowlist with a reason.
