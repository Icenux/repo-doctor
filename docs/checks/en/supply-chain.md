# supply-chain – Supply chain risks

**Category:** Security · **Severity:** MED (`requirements` without hashes LOW) · **Automatic fix:** no

## What the check looks for

Ways foreign code can get into the project during installation or a build. Files are only read (text, JSON, TOML), nothing is run or downloaded. Files up to depth 3 are checked, outside `fixtures/`, `testdata/`, `node_modules/` and `vendor/`. A pip requirements file is `requirements*.txt` / `.in`, `*-requirements.txt`, `*_requirements.txt` and anything in a `requirements/` folder (`requirements/base.txt`).

- **Dependency confusion:**
  - `--extra-index-url` in `requirements*.txt` / `requirements*.in` and `extra-index-url` in `pip.conf` / `pip.ini` – pip picks the higher version from both indexes, so a package with the same name on the public PyPI wins over the private one.
  - `index-strategy = "unsafe-…"` for uv in `pyproject.toml`.
  - unscoped packages (`internal`, not `@company/internal`) from a private registry configured in `.npmrc` – the same name on the public npm can take over the installation.
- **Tampered lockfile:**
  - `resolved` in `package-lock.json`, `npm-shrinkwrap.json` or `yarn.lock` points to a server that is neither the official registry (`registry.npmjs.org`, `registry.yarnpkg.com`) nor a registry from `.npmrc` / `.yarnrc(.yml)` / `bunfig.toml`;
  - a package in `package-lock.json` (versions 2 and 3 in `packages`, version 1 in the `dependencies` tree) or in `yarn.lock` without `integrity` – its content is not verified on install. An older `yarn.lock` with the checksum only in the URL (`…tgz#<sha1>`) is not reported, yarn verifies it;
  - `uv.lock` with an index that `pyproject.toml` does not list.

  Dependencies from git (`git+…`, tarballs from GitHub, GitLab and Bitbucket) and local paths are not assessed here, `deps-unpinned` covers them.
- **Registry over `http://`** – in `requirements`, `pip.conf`, `pyproject.toml` (`url = "http://…"`), `.npmrc`, `.yarnrc.yml`, `uv.lock` and in a lockfile's `resolved`. `localhost` and `127.0.0.1` (a local registry) are not reported.
- **`requirements*.txt` without hashes** – the file pins versions (`==`) but has no `--hash` anywhere – LOW.
- **Committed executable binary** – `.jar`, `.war`, `.so`, `.dll`, `.exe`, `.dylib`, `.msi`. The Gradle and Maven wrappers (`gradle/wrapper/gradle-wrapper.jar`, `.mvn/wrapper/maven-wrapper.jar`, at the root or in a monorepo subfolder, but only at exactly that place and only when its settings file `gradle-wrapper.properties` or `maven-wrapper.properties`, which the generator writes next to the jar, is tracked in the same folder – `libs/gradle-wrapper.jar` or a jar without the settings next to it is reported, at the root too) and files in test data folders (`test`, `tests`, `fixtures`, `testdata`, `examples` …) are not reported.
- **`curl … | sh` during a build** – in `Makefile` / `*.mk` recipes (also split over several lines with a backslash) and in `scripts` in `package.json`; `sh -c "$(curl …)"`, `bash <(curl …)` and `curl … | python3 -` count too. In CI workflows `ci-security` reports it, in Dockerfiles `docker-hygiene`, in `*.sh` scripts `shell-risks`.

Malicious packages from OSV.dev (`MAL-…` records) are reported by `deps-vulnerable`, always as HIGH.

## Why it matters

An attacker does not have to break your code – slipping in a package is enough. With dependency confusion they publish a package with the name of your internal one and a higher version to the public registry, and the installation picks it up on its own. Changing `resolved` in a lockfile in a pull request is almost invisible, and without `integrity` or hashes tampered content goes unnoticed. Over `http://` anyone on the way can swap a package. A binary in the repo cannot be reviewed, and `curl | sh` runs whatever is on the server right now.

## Steps

1. **pip:** instead of `--extra-index-url` use a single index that also mirrors the public PyPI, or uv with the default `first-index` strategy and packages assigned to an index (`[tool.uv.sources] internal = { index = "company" }`).
2. **npm:** rename internal packages to scoped ones (`@company/…`) and assign the scope to the registry in `.npmrc` (`@company:registry=https://…`). Register the scope on the public npm so nobody else can take it.
3. **Lockfile:** for an unexpected `resolved`, delete the lockfile and generate it again from the official registry (`npm install`); in CI install with `npm ci`, which verifies `integrity`.
4. **Hashes:** `pip-compile --generate-hashes` (or `uv pip compile --generate-hashes`) and install with `pip install --require-hashes -r requirements.txt`.
5. **http://:** switch the registry to `https://`.
6. **Binaries:** download them during the build from a verified source with a checksum or build them from source; if they do not belong in the repo, remove them from history (`git filter-repo`).
7. **Wrapper jar:** repo-doctor does not verify the Gradle wrapper jar by checksum – the official checksums are only on the Gradle website and are not shipped with the app. Check it by hand: `sha256sum gradle/wrapper/gradle-wrapper.jar` and compare it with the checksum for your version on the Gradle Distribution and Wrapper JAR Checksum Reference page, or generate the jar again from a verified Gradle installation (`gradle wrapper`). In CI the `gradle/actions/wrapper-validation` action guards this. For the Maven wrapper download the jar again (`mvn wrapper:wrapper`) and set `wrapperSha256Sum` in `maven-wrapper.properties`.
8. **`curl | sh`:** download the script to a file, check it with `sha256sum -c` and only then run it, or use a package from a package manager.
