# Changelog

Format based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), versions follow SemVer.

## [Unreleased]

## [0.5.2] – 2026-12-28

### Changed
- **Bundled dependencies updated:** the packages are built with the newest pinned versions (among others `httpx2` 2.18.3, `typer` 0.30.2 and `sse-starlette` 5.0.0). The app itself is unchanged.

## [0.5.1] – 2026-12-23

### Added
- **Ignored repos on the Dashboard (#299):** the `i` key (on the Dashboard and on the repo card) ignores a repo: its row is greyed out and in the triage it moves to the IGNORED group below NO FINDINGS. It only changes the look – the repo is still scanned and still shows its findings. Pressing `i` again cancels ignoring. The list is saved in `[ui] ignored_repos`; leaving a repo out of the scan is still done with `ignore_repos`.
- **Hidden findings screen (#301):** `h` on the repo card opens a screen with the findings hidden by the allowlist – what (check, finding, place), when it was hidden and why. `a` there returns the selected finding to the findings. The card shows the number of hidden findings in the findings title, in the hint and in the bar. New allowlist entries record the date (`added` in config.toml); older entries show "not recorded".

### Changed
- **repo-doctor is English-only:** the Czech interface and all translations were removed. Texts, reports, check documentation (`docs/checks/<id>.md`) and messages are in English.

### Removed
- **Language choice:** the `--lang` option, the `REPO_DOCTOR_LANG` variable and the language choice in Settings are gone; `[ui] language` in `config.toml` is ignored.

### Fixed
- **Copies of hosting-only repos after a history rewrite (#310):** the cached copy kept tags and branches deleted on the hosting and the old version of moved tags, so the scan kept reporting findings (`email-exposure`, `secrets-history`) from the rewritten history forever. The copy is now synced exactly: deleted tags and branches are removed, moved tags overwritten, only the default branch stays local, and after a rewrite the old commits are dropped from the copy (reflog and unreferenced objects).
- **Ignored repos are grey on the Dashboard (#299):** the row and the IGNORED group header used the dark green of the palette, which did not read as grey; they now use a real grey.
- **The ignore key is in the bar:** the Dashboard bar shows `i ignore / unignore` and the repo card bar `i ignore repo` / `unignore repo`, so the action can be found without the help.
- **A short network hiccup no longer marks a hosting as unavailable:** requests to hosting APIs that fail with a connection error, a timeout or 502/503/504 are retried twice (after 0.5 s and 2 s). Before, one failed connection among the many parallel requests of a scan showed the repo as "unavailable: ConnectError" or "timeout" in the summary, although the hosting was fine. Requests that change something (POST, PATCH…) are repeated only when they surely did not reach the server (the connection was not established).
- **Scanning a repo (`r`) always checks the current version (#300):** it first fetches news from the remote (`git fetch`) and takes data from the hosting APIs fresh instead of from the cache. A copy of a repo that exists only on the hosting is downloaded again before every check, even in offline mode (that mode only turns off network checks – vulnerabilities and hosting APIs, not downloading the repo). An old commit is never passed off as the current state: when the copy can't be downloaded (hosting unavailable, no access), the repo isn't checked and both the card and the message say why. For a local clone that is behind its remote after fetching, `r` offers to catch up with a fast-forward (with a preview, default Cancel) and then checks the repo again; when catching up isn't possible (uncommitted changes, diverged history), it says why.
- **config.toml edited outside the app:** a running TUI loads the change within two seconds (key bindings only after a restart) and reports an invalid file, keeping the current settings. Previously it didn't load the change and overwrote it with its old copy at the next save from the app (hiding a finding, ignoring a repo, Settings).
- **`shell-risks` recognises `gradlew` from newer Gradle:** Gradle 9 writes `gradlew start up script for POSIX` into the header (previously `Gradle start up script`) and no longer calls the `GradleWrapperMain` class, so the generated launcher was judged as a hand-written script without `set -e`. Risky patterns are still looked for in it.

### Security
- **Dependencies:** mcp and mcp-types 2.4.1, pygments 2.21.1 (patch releases).

## [0.5.0] – 2026-12-18

### Added
- **The MCP server sees the same data as the TUI and the JSON report (#285):** findings in `repo_findings` and `search_findings` have the rule (`kind`), path, line, commit and its date, check data and the result of token verification if the user ran it in the app; `repo_findings` also returns groups of identical findings with their fingerprints. A new tool `repo_card` shows the repo card: score breakdown by severity with per-check caps and HIGH guesses, CI, branch protection, alerts, open PRs, languages, size, dependencies, history, hosting data and skipped checks. `repo_status` adds the pulse over 30 days, the state against the upstream branch (ahead/behind) and the state of the fix branch, both only from local refs without a fetch. `last_scan_summary` counts repos without a pulse, unchecked repos and repos with an incomplete scan, hosting problems and the difference from the previous recorded scan (the difference only when the server sees all repos from the scan – the history has totals for all of them and with a limited scope it would reveal movement in repos outside it). `list_repos` also filters repos without a remote, repos only on the hosting and repos with an incomplete scan. New tools `allowlist_entries` (hidden findings with the kind of reason and statistics of noisy checks) and `setup_overview` (watched folders, hostings without tokens, optional tools, MCP settings). Everything is read-only, with masked secrets and e-mails, and limited to the watched folders. Token verification, PRs and CI of the fix branch and the list of remote repos without a clone are deliberately not offered over MCP, because they need a token at the provider or the hosting.
- **Hiding the preview on the Dashboard (#285):** the `v` key hides the preview of the selected repo below the list and gives its rows to the list; pressing `v` again shows it. The choice is saved in `[ui] show_preview` (default `true`), the key can be remapped in `[keys]` (`toggle_preview`) and it is in the key bar, help and command palette.

### Changed
- **The default history scan limit is 120 s (previously 60 s, #285):** gitleaks and the built-in scanner share the `limits.history_timeout_s` limit, gitleaks may use at most half. With the original 60 s gitleaks would get only 30 s and on a slower or busy machine the "Incomplete scan" finding would appear even for repos that passed before. With 120 s gitleaks has the same 60 s as before and the built-in scanner gets its own 60 s on top.
- **Dashboard instead of Overview (#285):** the first tab is called Dashboard – in the tab bar, breadcrumbs, help, command palette, key descriptions (also in the README tables) and in messages that name the screen ("Running, waiting on the Dashboard"). The app name on the left of the tab bar is gone on all screens; the freed space goes to the tabs, so full names fit into about 110 columns (previously about 125) and only numbers remain below 100 columns.
- **Visibility in its own column (#285):** the HOSTING column shows only the hosting, and public / private / unknown is in a separate VISIBILITY column, both aligned under their headings. In a narrower terminal the list first hides Activity, then Hosting and finally Visibility – a public repo signals a risk, and the hosting is also visible in the left panel.
- **No more "no pulse" (#285):** the confusing count "no pulse N" disappeared from the summary on the Dashboard. The age of the last commit is still shown in the Activity column (in a warning colour after `limits.no_pulse_days` days) and the limit is called "inactive repo (days without a commit)" in Settings. The `limits.no_pulse_days` key and the `no_pulse` field in the JSON report stay unchanged.
- **The ▲ HIGH filter matches the HIGH group (#285):** the severity filter in the left panel counts and filters the same way as the groups – a HIGH finding with guess confidence counts as MED. Previously the ▲ HIGH filter showed one repo more than the HIGH group. Such a repo has a question mark in the ▲ column (e.g. `1?`), just like `▲?` on the repo card, so it is clear why it is in the MED group.
- **Current screenshot in the README (#285):** the Dashboard image in the README is regenerated from sample data and shows the current look (Dashboard tab without the app name, coloured filter, new marks in the GIT column). Older images in `docs/screenshots/` that nothing links to are deleted. The test sample data uses a placeholder user `user` as the home folder, which the personal data check treats as neutral, so a scan of the project's own repo no longer reports them.

### Fixed
- **`forge-ci-failing` ignores runs started by GitHub itself (#285):** the dependency graph's "Graph Update" (event `dynamic`) was taken as the last CI run on the branch. When it failed because of an error at GitHub, the repo showed "CI failed" even though its own CI passed.
- **`deps-outdated` respects the upper bound from `pyproject.toml` (#285):** a version beyond a bound the project set itself (`package<2`) is deliberately held back and is not reported as outdated.
- **The Arch installation test has its image pinned to a digest (#285).**
- **The project's own repo according to its own scan (#285):** the release build no longer leaves a token in `.git/config` (`persist-credentials: false`) and its image is pinned to a digest; the test for hidden Unicode characters builds them from escape sequences, so there are none in the source; a `SECURITY.md` with the private vulnerability reporting process was added; dependency locks are updated (among others sse-starlette 4, mypy 2.5, uvicorn 0.58).
- **State against the remote on the Dashboard and in Sync (#285):** the GIT column showed as `↑N` the sum of unpushed commits in all local branches from the time of the scan, while Sync showed the current branch against its upstream, live. For the same repo the Dashboard reported `↑45` and Sync "behind by 25, ahead 0". Both are now computed by one function: `↓N ↑N` in the GIT column is the current branch against its upstream (as of the last fetch, the same numbers as `↓ ↑` in Sync and in `repo-doctor sync`), unpushed commits in other branches are shown separately as `⎇N`. It is always measured against the remote the branch has configured, even when the repo has several remotes. After a fetch or catch-up in Sync the Dashboard takes over the live state. The JSON report has new fields `upstream`, `ahead` and `behind` in `state` (`schema_version` stays 3).
- **Scanning for secrets in current files of large repos (#285):** `gitleaks` went through the whole working tree including ignored folders (`node_modules`, `build`, `.gradle`, `.venv`…) and for large repos didn't finish even in 900 s, although its findings from those folders were thrown away anyway. Now it gets only tracked and untracked non-ignored files, just like the built-in scanner, so the scan takes time in proportion to the tracked content. Findings in tracked files and their fingerprints don't change.
- **Double "Incomplete scan" on a history timeout (#285):** gitleaks used up the whole `limits.history_timeout_s`, the built-in scanner then started with no time left and both added a finding with the same fingerprint. Both scanners now share a limit: gitleaks may use at most half, the built-in scanner the rest. A timeout produces a single finding saying which scanner didn't finish.
- **Colours of the severity filter (#285):** the ▲ HIGH / ◆ MED / ● LOW rows in the filter in the left panel have severity colours (mark and label) like the rest of the app.
- **Number forms for secrets (#285):** "1 secrets by hand" appeared in the Next step column, in the preview and in the status line of the repo card ("1 secrets have to be replaced"), and "5 PR waiting for CI" in the "What now" line. Singular and plural now have their own texts.
- **Check accuracy after an audit of a real repo (#285):**
  - `email-exposure`: reported only the address from `git config`. A second personal address of the same person on another domain, used under variants of their name, was not found. Now your names also include the login from the hosting's noreply address and the names on commits with your address or the noreply address, compared without diacritics and separators. An address on another domain that appears in the history only under your names is a separate finding "Another personal address" (LOW, likely). Addresses also used by someone else and bots are not reported. Commits are counted from tags too, not just from remote branches.
  - `forge-security-features`: when GitHub didn't return the state of the features (token without admin rights), the check stayed silent as if everything was enabled. Now it finds out the state even without admin rights from the alerts API ("Dependabot alerts are disabled", "Secret scanning is disabled"). What can't be found out even so is skipped with a reason, or a note about an incomplete scan is added to the findings. For alerts disabled in the repo, `forge-security-alerts` no longer says "the token lacks permission" but that they are disabled.
  - `project-docs-missing` and the repo detail: "4 people contribute" was one person under three variants of name and address plus `dependabot[bot]`. Authors are now counted as people: without bots, merged by address, name and the login from the noreply address and by `.mailmap`. The check and the repo detail use the same function.
  - `forge-mirror-drift` no longer repeats what `default-branch-behind` reports when the local default branch is only behind the fetched `origin/…` and that matches the hosting. Diverged branches and a hosting ahead of the fetched state are still reported.
  - `autorun-files`: the finding text for AI assistant instructions (`CLAUDE.md`, `AGENTS.md`…) is neutral and fits both your own and someone else's repo: "before you run an assistant in the repo, check what they contain". It is still reported in your own repo.
  - `deps-install-scripts`: number agreement in the sentence ("1 dependency runs", "2 dependencies run"). An optional package only for some systems (`fsevents`) still counts, but the message marks it `(darwin only)`.
  - `secrets-tree` and `secrets-history`: a HIGH "Generic secret" for values that are obviously not secrets. These were mappings of rule names (`"anthropic-api-key": "anthropic-key"`) and the placeholder `change-me-in-production` in a test. Placeholder values are recognised with a hyphen too (`change-me`, `replace-me`). The name of another key (only lowercase letters in words, no digits, a single word `key`/`token`/`secret`…) is not reported by the generic rule, both in the tree and in the history (also in commits outside branches). The same values from gitleaks count among the hidden made-up ones. A generic secret in an example (guess, "looks like an example") has severity LOW instead of HIGH. A provider format stays HIGH even in a guide.
  - `license-compat` reported `pyinstaller` (GPL-2.0-only) from `requirements-build.txt` and the `build` extra in an MIT project. Requirements files with `build`/`packaging` in the name and the extras `dev`, `test`, `docs`, `build`… in `[project.optional-dependencies]` are now treated as development ones, so their licenses aren't checked. A package that is also in the runtime `dependencies` is still checked. PyInstaller (GPL with a bootloader exception) is not reported at all.
- **The `scan --scheduled` message:** the refusal of combining `--scheduled` with `--report` or `--output` was always printed in Czech. The text is now consistent with the rest of the interface.
- **Arrows and `h` / `l` in the confirmation dialog:** the keys were supposed to switch between buttons, but they were bound to an action the dialog doesn't have, so they did nothing and only `Tab` worked. Now `←` / `h` selects "Cancel" and `→` / `l` the confirm button; the default choice stays "Cancel".
- **Other screens after the first real use (#285):**
  - Export: after exporting from the path field (`Enter`) the focus stayed in the field and the tab digits (`4` Settings…) were typed into the path. After a successful export the focus returns to the format choice and the tabs work.
  - A repo only on the hosting (scanned from a cached copy) doesn't offer a treatment: the preview on the Dashboard, the repo card footer and the phases at the top show a clone (`3` Remote repos) as the next step, the phases are `scan → clone → treatment`; pushing fixes isn't offered for it.
  - Cleanup shows progress (`Computing sizes… 2/37 · repo`) and the table header right from the start. Computed sizes are valid until the next scan or cleanup, returning to the screen doesn't compute them again; `ctrl+r` recomputes them manually.
  - Repo card: a long check ID (`forge-no-branch-protection`) is shortened with an ellipsis and always separated from the message by a space; the full ID is in the diagnosis title.
  - Remote repos: the description uses the free width of the row and ends with an ellipsis when it doesn't fit. The "state" column (almost always empty) is gone, archive and fork are a label next to the repo name.
  - Settings: the lists of checks and MCP writes don't have their own scrollbar next to the page scrollbar, the page scrolls to follow the selected row. The top and bottom bars compute their width the same way even before the screen is laid out, so the connection state and `esc back` are in the same place on all screens.
  - Help: keys have padding on the right in the highlighted box too, and a wrapped bullet continues under the text, not at the left edge.
  - Hostings: instead of "untested (T)" after a scan that read from the hosting, the state from the last scan is shown with time and number of repos (`✓ scan 2026-12-18 10:46 · 12 repos`); `T` still tests the connection right away.
- **Space after the label in the diagnosis on the repo card:** the label "confidence" was longer than the column computed for the labels, so the value stood right after it (`confidencecertain`). The column width is now taken from the longest label, for a single finding and for a group of identical findings.

## [0.4.9] – 2026-12-17

### Added
- **Optional check whether a found token is valid (#258):** a valid token is urgent, a revoked one only means cleaning up history. On the repo card, the `t` key on a `secrets-tree` or `secrets-history` finding (in the CLI `repo-doctor verify-token <repo> --finding <fingerprint>`; without `--finding` it lists findings with their fingerprints) shows a preview with the exact address the token will be sent to and waits for confirmation, with "Cancel" as the default. It then sends a single read-only "who am I" request to the provider's official API based on the token format: GitHub, GitLab, npm, Slack, Hugging Face, DigitalOcean and Stripe. The token only goes to a provider that could have issued it: GitLab only according to the repo's remote (gitlab.com, or your https hosting of type gitlab on the same host), GitHub not when the remote points to a GitHub Enterprise from the configuration; otherwise verification is refused without a single request. Only https, no redirects and no proxy from the environment, a 10 s limit, no retries. The result is valid / invalid / cannot verify: "valid" raises the finding's confidence to certain, "invalid" neither hides the finding nor lowers its severity. The token is read only when the action runs, is kept only in memory and is never written or printed anywhere; only the result is kept from the response. By default nothing is verified; a scan, a scheduled scan, `guard` and the MCP server never start verification, and it is refused in offline mode. PyPI and AWS offer no read-only request, so they are not verified.
- **Reason for hiding a finding and statistics of noisy rules (#257):** `a` on the repo card opens a dialog where you pick a reason with a single key: `p` false positive, `a` accepted risk, `t` test data, or `v` a custom reason as text like before. The reason kind is stored with the allowlist entry (`kind = "false_positive" | "accepted_risk" | "test_data"`); older entries without it keep working and hide the same things. Settings has a "kind" column in the allowlist table and below it a line with the checks most often hidden as false positives; `repo-doctor config allowlist [--top N]` prints the same, including counts by kind. The statistics are computed only from `config.toml` on your computer, nothing is sent anywhere. The dialog keys can be remapped in `[keys]`.
- **Corpus for measuring check accuracy (#256):** 32 small sample repos that the test builds at runtime (no network, nothing copied from other projects) modeled on patterns from real public projects: a test `.env` with harmless values, a key in a tutorial, a library without a lockfile, a monorepo with Gradle and Maven wrappers, tests via `make` and `npm run`, placeholder paths to the home folder, `workflow_run` with code from a PR, a Dockerfile without `USER` and more. Each one states what should be found (check, severity, confidence) and what should not. `tests/test_corpus.py` computes precision and recall and fails when they drop below the recorded level; scanning the corpus takes about 5 s. Known check bugs are marked in the corpus as expected failures with a reason, and the test reports when someone fixes them. The manual script `python -m tests.oss_corpus` downloads six pinned public projects at exactly the given commit, scans them offline and prints the difference against the labeled expectations; it does not belong in the tests or CI.

### Changed
- **Identical findings on one line (#255):** findings of the same check and the same rule (e.g. 31× unpinned action) are a single line in the MD and HTML report and on the repo card, with the number of locations and an expandable list. On the card, Enter expands the group; the group diagnosis shows the locations and the steps once for all of them; opening the file and hiding the finding (allowlist) work per location. The JSON report still has all individual findings and additionally `repos[].groups` (check, rule, highest severity, count and finding fingerprints; `schema_version` stays 3). Fingerprints do not change, hidden findings stay hidden.
- **One deduction cap per check (#255):** the cap applied separately to each severity, so when some findings of one check moved from MED to LOW (unpinned actions by owner, #254), the score dropped even though nothing got worse. Now a check has one cap based on its most severe finding (▲ 50, ◆ 18, ● 6) and less severe findings only fill it up. Lowering a finding's severity therefore never lowers the score.
- **ci-security: unpinned actions by owner and ref (#254):** all unpinned actions used to be MED alike, whether it was `actions/checkout@v4` or a third-party action on the `@master` branch. Now a GitHub action (`actions/…`, `github/…`) is LOW on a tag and MED on a branch, a third-party action is MED on both a tag and a branch, and HIGH only in a workflow with secrets (as before). A branch changes with every push without a release: the message says so, it comes first among the workflow's unpinned actions and the finding data has `owner` and `ref_type`. The finding key does not change, so allowlist exceptions still apply, and pinning to a SHA in Treatment works for all of them.
- **deps-vulnerable: direct and transitive, runtime and development dependency (#254):** the finding message and data say whether the vulnerable package is a direct or a transitive dependency and whether it is a runtime or only a development one – based on `package-lock.json`, `uv.lock`, `poetry.lock`, `pdm.lock`, `Pipfile.lock`, `composer.lock`, `pubspec.lock` and manifests; where it cannot be determined, it says "unknown". A vulnerability in a development-only dependency is one level lower than in OSV; a transitive runtime one keeps its severity, and malicious packages (`MAL-…`) always stay HIGH.
- **JSON report schema identifier:** the schema's `$id` is `urn:repo-doctor:report-schema:v3`, without a hosting account address.
- **Finding confidence and content-based assessment of sensitive files (#252):** besides severity, every finding has a confidence – certain, likely or guess. It is in the JSON report (`findings[].confidence`, `schema_version` is 3), in the MD and HTML report next to the severity, on the repo card (a "confidence" line in the diagnosis) and in MCP. Only certain and likely findings push a repo into the HIGH band (score 1–39) and into the HIGH group in triage; a HIGH guess deducts points with the same caps but counts toward MED and LOW (`▲?` on the card). `env-committed` reads the content of `.env` and `terraform.tfvars`: only placeholder, empty, boolean or small numeric values give a LOW guess, a value that looks like a secret (same rules and entropy as the secret scanner) stays HIGH. The whole value must be a placeholder (`changeme-<token>` is not), a variable reference only as a whole (`$VAR`, `${VAR}`, `${VAR:-…}` with a harmless default value), in a URL the user, the password (everything up to the last `@`, including `/`) and parts of the path and query are assessed, under a password-type key even a small number is a secret (`DB_PASSWORD=1234`, `PIN=4821`, not `TOKEN_TTL=3600`), and password-type keys are recognized even when joined (`DBPASSWORD`, `GITHUBTOKEN`) or ending in `_KEY`; `BYPASS_CACHE`, `AUTHOR` or `PRIMARY_KEY` are not secrets. For a guess, both the fix and the card ask for password rotation only conditionally (if the file ever contained real values, they remained in the history, where `secrets-history` looks for them), and in the findings list a HIGH guess is marked `▲?`. Private keys, Terraform state, kubeconfig and similar are reported as before. Secrets in `docs/`, `examples/`, tests and `.md`/`.rst` files get one level lower confidence and the label "(looks like an example)"; they are not discarded, and a token in a provider's format stays at least likely. The same applies with and without gitleaks. The "Connection string with password" rule also finds a password containing `/`. Finding fingerprints do not change, the allowlist still applies.

### Fixed
- **Leftovers from the check accuracy milestone (#277):**
  - `ci-security`: an unquoted untrusted GitLab variable inside a command substitution in double quotes (`"$(git log $CI_COMMIT_BRANCH)"`, also `` "`…`" ``) is reported – the substitution starts a new command line and splits the variable into words. `"$(git log "$CI_COMMIT_BRANCH")"` is not reported (it used to be). Indirect `${!CI_COMMIT_BRANCH}` is reported as high even in quotes: the variable's content is taken as a name, and an array index (`a[$(command)]`) is evaluated as code. The exception for `[[ … ]]` stays just as strict.
  - `docker-hygiene`, `python-risks`, `shell-risks`, `iac-risks`, `js-risks`, `code-risks`, `compose-risks`: findings carry a rule (`kind`, e.g. `pipe-to-shell`, `sql-concat`, `root-user`), so only identical findings are grouped on one line, not different rules of one check. Finding keys and fingerprints do not change, the allowlist still hides the same things. `kind` is also in the JSON report and in the diagnosis on the repo card (a "type" line).
  - `curl | sh` (`shell-risks`, `ci-security`, Dockerfile): searching for a pipe after `curl`/`wget` is linear – previously up to 500 characters were tried from every `curl` on a line, so a line full of `curl ` cost a hundred times more than its length. The matched spans are the same (a test compares against the original pattern).
  - Token verification: a GitHub App installation token (`ghs_`, including `GITHUB_TOKEN` from Actions) cannot call `/user` and always ended as "cannot verify". Now it is verified with a request to `api.github.com/rate_limit` (only request counts, no data, does not count toward the limit); "valid" only when the response shows the limit of an authenticated token, because it also answers 200 without authentication. The other verification rules (fixed host, no redirects, refusal for GitHub Enterprise, one request, the token is never stored) apply unchanged.
- **HTML report on a narrow screen (#277):** below 640 px the "where" column is not hidden but moves below the finding text – for a group of identical findings together with the expandable list of locations, which previously could not be opened on a phone. No extra JavaScript, the report stays a single file without external resources.
- **Hardening after the accuracy milestone (#277):**
  - TUI: a late result from a thread after a screen is closed no longer uses an internal Textual module (`textual._context`); the screen remembers the app when the work starts. A test ensures the app imports no internal Textual module.
  - Credential helpers from the global configuration: the query for them had a 5 s limit; under heavy machine load it timed out and fetch then ran without the user's helpers. The limit is now the same as for other git commands, and a failed query is not remembered for the rest of the run.
  - TUI tests wait for the app state (running scan, dialog, finished workers including those started while waiting), not for a fixed pause; under machine load they used to fail occasionally.
  - The weekly dependency update workflow assigns the PR based on the repository variable `PR_ASSIGNEE`; without it the PR stays unassigned.
- **Check defects found by the corpus (#273):** exceptions only for an exactly defined harmless form, anything else is still reported; the corpus no longer has any known defect.
  - `env-committed`: an Android debug keystore (exactly `debug.keystore` next to a module's `build.gradle`/`build.gradle.kts` or in the `.android` folder) is LOW, likely – the `android` password is publicly known. A keystore with a different name or elsewhere stays HIGH. `kubeconfig.yaml`, `kubeconfig.yml` and `*.kubeconfig.yaml`/`.yml` are now recognized.
  - `ci-security`: an unquoted untrusted GitLab variable inside `[[ … ]]` (`if [[ $CI_COMMIT_BRANCH == "main" ]]`) is not reported as an injection – only when the test contains no arithmetic, `-v`, command substitution or extended `${…}`. `[ $VAR = x ]`, `echo [[ $VAR ]]` and `[[ … ]] && eval $VAR` are still reported.
  - `git-config-risks`: `core.editor` with the bare name of a common editor (`vim`, `nano`…, without options, path or shell characters) and `merge.<x>.driver` with a value of exactly `true` or `false` are not reported as an injected command; `vim -c '!…'`, `sh -c …`, `./vim` or `true; …` are.
  - `gitmodules-gitattributes`: `merge=ours` whose only set option is `driver = true` (or `false`) is not reported as a custom driver.
  - `autorun-files`: `.vscode` and `.claude` are recognized only as a whole path folder (`foo.vscode/tasks.json` is not a VS Code setting), and `.claude/settings.json` as well as `.claude/settings.local.json` are also looked for in monorepo subfolders.
- **Detection gaps from an independent review (#266, git configuration, CI, dependencies, static analysis and infrastructure):** verified on purpose-built repos, with a test for each item.
  - `git-config-risks`: `[http] sslVerify` without `=` is enabled for git and is no longer reported as disabled; `credential.helper = store --file=…` (also for a specific URL) has a warning about plaintext passwords and names the file.
  - `ci-security`: `.gitlab-ci.yml` with the `!reference` tag is checked (previously only "incomplete scan"). Download-and-run is also recognized as `sh -c "$(curl …)"`, `bash <(curl …)`, `curl … | python3 -` and across lines joined with a backslash, likewise in Makefile, `package.json`, Dockerfile and shell scripts; quoted text after `echo` is not reported, substitutions `$( … )` and `` `…` `` in double quotes (`echo "$(curl … | sh)"`) are. Writing an untrusted variable to `GITHUB_ENV` is also found via `tee -a`, a `{ …; } >>` block, a heredoc and with a variable from the job's or workflow's `env:`.
  - `deps-vulnerable`: a Gradle version catalog with a table in `[versions]` (`{ strictly = "4.12.0" }`) is read; the fixed version for Maven is also found with a qualifier (`31.0-jre`, `5.3.0.RELEASE`). `requirements/*.txt` and `*-requirements.txt` are recognized (also in `supply-chain`).
  - `supply-chain`: `package-lock.json` version 1 (the `dependencies` tree) is analyzed, and `yarn.lock` without `integrity` is reported.
  - `python-risks`: SQL built with `+` with text after the variable and `execute(text(f"…"))` are reported, `IN ({placeholders})` with parameters is not; `zf.extractall()` on a zip is not reported as `tarfile`.
  - `js-risks`: JWT `none` anywhere in the list of algorithms; CORS `*` only with `credentials: true` in the same object or block; `shell: true` only in a file that actually imports `child_process`.
  - `trojan-source`: joiners U+200C/U+200D next to ASCII characters and direction marks (LRM, RLM, ALM) on a line without right-to-left script; emoji, Persian and Hebrew text are not reported. `shell-risks` recognizes the shebang `#!/usr/bin/env -S bash -e`.
  - `iac-risks`: a password written directly in an Ansible task (also in the free-form `password=…`) and `ansible_password` / `ansible_ssh_pass` in a YAML inventory as well as `hosts.ini` are a MED plaintext password finding.
  - `docker-hygiene`: `curl -okernel.tgz`, `-dkey=1` and `-uuser:x` are not reported as `curl -k`, `sudo curl -k` is; two `EXPOSE 22` lines each have their own key.
- **Secrets: detection gaps from an independent review (#266):**
  - With gitleaks installed, the built-in rules apply the same as without it. The built-in scanner now always runs (in the tree and in history) and gitleaks only adds findings it does not have; previously, with gitleaks, tokens for Discord, Mailgun, PyPI, Tailscale, Telegram, Slack `xapp-`/`xoxp-` and Google Cloud service account keys were missing, and `.npmrc`, `.docker/config.json` and Azure were named "Generic secret". Generic gitleaks rules in fixtures are skipped as with the built-in scanner. If gitleaks does not finish in time, the built-in scanner's results remain. Finding keys are the same with and without gitleaks.
  - `repo-doctor:allow` on a committed line also applies to gitleaks findings in history: gitleaks does not print the `Line` field, so the line is read from the commit.
  - Obviously made-up values after a provider prefix (`tskey-auth-xxxx…`, Telegram with all `x`, `hf_YOURTOKENHERE…`) are not reported.
  - A bare Azure Storage account key is found even without `AccountKey=`.
  - Notebook: each text output of a cell is searched separately, so every secret is found, not just one.
  - Binary files outside archives (executables, `.pyc`, databases) are searched in printable spans; those larger than the limit are reported as `scan-incomplete` (except images, audio, video, fonts and PDF).
  - History: the last stash after the reflog is cleared, dropped stashes and messages of completely unreachable commits are searched.
  - Masking credentials in URLs (logs, git errors, remote addresses) handles a password with `/` and `@` (`https://u:pa/ss@host`).
  - repo-doctor does not verify the Gradle wrapper jar with a checksum (the official checksums are not shipped with the app); the manual steps are in the `supply-chain` description.
- **Secret finding keys with gitleaks (#266):** a finding that was previously reported only by gitleaks under its rule name and is now also found by the built-in scanner has a new built-in key (the same with and without gitleaks). An allowlist entry with the original key stops applying, and the finding needs to be hidden again.
- **personal-data: letter case with diacritics and paths of different users (#266):** a term with diacritics in a different letter case (`ÜBER` for `über`) is also found in history. Paths to home folders of different users with the same initial letter are separate findings (the second has the key `home:n***#2:…`, the first does not change). Your own home folder in history has the message "added a path to your home folder" instead of "your term /***" and is not reported a second time if it is also in the current files.
- **TUI: crash after closing a screen before threaded work finished:** the same bug as in Publishing fixes and Remote repos remained on the Sync, Cleanup, Tools, Folders, Treatment and Settings screens and in the folder dialog and the wizard. Anyone who closed the screen before loading finished crashed the app (`NoMatches` or `NoActiveAppError`). Now all screens hand over the result from the thread through one shared path: a closed screen does not draw it, and a finished step (cleanup, catching up, treatment, clone) at least announces it. A finished treatment no longer switches anywhere after the screen is closed. A test ensures a new screen with threaded work does not use another path.
- **TUI: a one-off scan showed the change "since yesterday" from the saved history:** with folders from the command line, the status line showed a change in the finding count that belongs to the usual folders. It is now not shown for a one-off scan.
- **TUI: category filter on the overview without a key and state:** the "category" line in the FILTER block now has a checkbox and the `alt+4` key (cycle categories) like the other filters.
- **The README mentioned an AUR package:** it does not exist, the mention is gone.
- **Treatment damaged files and offered fixes that cannot be done (#259):** a fix that rewrites an existing file dropped the executable bit (`100755` → `100644`) and replaced non-UTF-8 bytes (a Latin-1 comment in `.gitignore` or `Dockerfile`) with the `�` character. It appended LF lines to a file with CRLF. Now the file mode from git, the bytes and the line endings are preserved; a symlink is never rewritten into a regular file. `line-endings` stores native CRLF files (`.bat`, `.ps1`…) in git with LF, so the working tree stays clean after merging and the next scan does not report `uncommitted`. `compose-risks` marks as fixable only services where the fix can be done: a service with `ports: ["3306:3306"]` no longer blocks fixing another service, and the reason matches the notation. `docker-hygiene` with `USER root` after `CMD` adds `USER 65534:65534` at the end so that it takes effect. `repo-doctor fix --variant check:variant` accepts the value (previously "Unknown checks") and the preview shows one combined diff per file, the same as the resulting branch. The header of check descriptions states the automatic fix correctly (a test ensures it), and the message says "1 file" instead of "1 files".
- **TUI: a missing editor froze the app:** `o` on the repo card with an editor that is not installed (e.g. the default `vi`) left the terminal blank, and the app did not respond even to `Esc` and `Ctrl+C`. Textual restores the screen after suspending only on a normal exit, not after an exception. The screen is now always restored and shows the error "Editor … is not installed". The same applies to installing a tool in the terminal on the Tools screen.
- **TUI: folders from the command line overwrote the saved scan:** `repo-doctor ~/other-folder` promises that nothing is saved, but it first showed the old result for all folders and saved the scan of the given folder (after `R`) as the latest result and into the history. The next regular launch then showed only that folder. Now the given folders are scanned right after startup, and neither the saved scan nor the history changes.
- **TUI: the alt+1/2/3 filters did not work in a Linux terminal:** the terminal sends Alt as ESC + character, and Textual 8 converts the sequences ESC 1/2/3 into the characters ¡ ™ £ (macOS Option shortcuts), so the ▲ HIGH, ◆ MED and ● LOW filter never arrived. Alt + digit shortcuts now also respond to these characters (even after remapping in `[keys]`).
- **TUI: the organization field in the hosting dialog was not visible:** in the Add / Edit hosting dialog the "user" field took the full width (the rule `.dialog Input { width: 100% }`), so the "organization / group" field next to it was not drawn and typed text was not visible. Both fields now share the row.
- **Secrets: `repo-doctor:allow` did not work with gitleaks:** with gitleaks installed, the `repo-doctor:allow` comment on a line was not applied (gitleaks only knows `gitleaks:allow`), so the finding remained. gitleaks results are now filtered the same way as the built-in scanner.
- **TUI: tab bar between 121 and 131 columns (English):** the bar shortened tab names and left out the app name just to fit a long connection status. The "Tools" tab has the same full and short name, so shortened tabs looked like full ones. Tabs now take priority: the connection status is shortened to `● online` first.
- **TUI: Remote repos crash after leaving quickly:** when the screen was closed before the hosting returned the list of repos, the app crashed on a missing widget (`NoMatches '#remote-page'`). A list that arrives late is now not drawn.
- **TUI: the Theme command in the palette crashed the app:** the palette (`ctrl+p`) offered Textual's built-in "Theme" command. repo-doctor's styles only know their own theme, so another one (e.g. `textual-light`) ended with a stylesheet error and a crash. The command is no longer in the palette.
- **TUI: the allowlist in Settings showed only the header:** the table of hidden findings at the end of the scrolling screen got only the remaining space, so rows were not visible and `d` removed entries blindly. The table now grows with the number of entries (at most 12 rows).
- **Fewer false positives (#253):** a scan of public projects showed findings that mean nothing.
  - `deps-lockfile-missing` reported MED for npm and Python libraries (express). A published library (an npm package with `files`/`main` without `private`, a Python package with `[build-system]` without an entry point) now gets LOW with an explanation. The estimate is cautious: when in doubt it is treated as an application and stays MED.
  - `tests-not-in-ci` did not recognize tests run via `make richtest` (cobra). The check now reads Makefile targets (including dependencies, `$(MAKE) -C`, `include`), scripts in `package.json` (`npm run`, `pnpm`, `yarn`, `bun`) and recipes in `justfile`, and traces where the call leads. Nothing is run, depth and file size are limited. CI that really does not call tests is still reported.
  - `personal-data` reported placeholder names in paths (the home folder of user `hello` or `foobar`). The list of sample names is longer (`foobar`, `hello`, `someone`, `user1`…).
  - `shell-risks` rated generated `gradlew` and `mvnw`. They are recognized by name and the generator header and skipped; a hand-written script with the same name is still rated.
  - `supply-chain` and `scan-incomplete` reported the Gradle/Maven wrapper jar in a monorepo subfolder (`service/gradle/wrapper/gradle-wrapper.jar`). The exception now also applies in subfolders, but only at the wrapper's location.
- **Hardening after #253 (#265):** the content of a scanned repo is untrusted input, and three new exceptions could be abused.
  - `tests-not-in-ci` got stuck on a crafted Makefile or justfile: the expressions for rules and recipes were quadratic to cubic on a long line (a line with a few thousand spaces = tens of seconds, longer ones minutes). The expressions now have no overlapping parts, and a line longer than 4096 characters (including one joined from `\` continuations) is not read.
  - `shell-risks`: the generator header in `gradlew`/`mvnw` turned off the whole check for the file, so adding a comment was enough to hide `curl … | sh` or `eval`. The header now turns off only the rule about a missing `set -e`; risky patterns are still reported.
  - `supply-chain` and `scan-incomplete`: the wrapper jar is skipped only when `gradle-wrapper.properties` or `maven-wrapper.properties` respectively is also in git in the same folder (including the root). A jar with only the wrapper's name and path is reported as before.
- **TUI: texts referred to the removed "Notifications":** the "Heal and carry through to merge" and "Finish automatically" dialogs, the message after starting a workflow and the help sent users to the Notifications block, which was replaced by the "Running and waiting" block in #215. The texts now name the "Running and waiting" block.

## [0.4.8] – 2026-12-16

### Fixed
- **Installation on Arch Linux:** the README recommended the `repo-doctor-bin` package from the AUR, which does not exist, and the `PKGBUILD` from the release downloaded the tarball from the `v0.4.7` tag (tags have no "v", so 404). The README now describes installing the package from the release with `sudo pacman -U`, the `PKGBUILD` points to the right tag and a release test guards it. The update advice for pacman no longer refers to an AUR helper.
- **TUI: the "Running and waiting" heading in English:** the longer translation (RUNNING AND WAITING) wrapped onto two lines of the left panel together with the item count. When it does not fit, the count is appended without a dot, or left out.
- **TUI: English texts of Hostings and Remote repos:** the frame of the Hostings screen had a Czech heading in English, and Remote repos said "1 repositories without a local clone".
- **TUI: crash of the Publishing fixes screen after closing it quickly:** when the page was closed before the branch status lookup finished (e.g. `p` followed right away by `Esc`), the app crashed on a missing widget. The status is now just remembered for the overview.
- **Aftermath of #230:** the score explanation in the card header is no longer cut off in a narrower terminal and continues on the next line. The preview in the overview for a repo without a fix branch (or with a merged one) says "nothing to publish". The MCP tool `last_scan_summary` returns a `language` field with the language of the finding texts and warns when the saved scan is in a different language than the one the server runs in.
- **TUI: inconsistencies found while going through repos without a remote (#230):** a TUI in another language no longer shows a saved scan with finding texts in the language it was created in (a scan from the TUI, a scheduled scan or the MCP server) – the scan remembers its language, and in another language a new one runs after startup. A fix branch already merged into the default branch (0 extra commits) no longer counts towards "What now", "Running and waiting" or the "Next step" column, and the Publish page says there is nothing to publish; actions without a given branch take the newest unmerged one. For a repo without a remote the only path is a local merge: cards, "Next step", the footer, the timeline and the progress in the breadcrumb line (`✓ scan ── ● treatment ── ○ local merge`), `D` only shows a warning. The repo card is redrawn after a new scan, so the finding groups match Treatment. The card header has the score and its breakdown on a line of its own and explains how the deductions add up: a cap per check, MED and LOW together at most −60, and with a HIGH finding a score of 1–39. An offline scan of a repo without a remote says "repo has no remote" instead of "offline mode", and the repo progress in the overview preview has labels whenever they fit.

### Changed
- **TUI: one key, one meaning (#219):** in the overview, the repo card, Treatment and the Publishing fixes screen a key now means the same thing everywhere. `p` opens Publishing fixes from the overview too; the "problems only" filter is on `P`. "Heal and carry through to merge" (Treatment) and "finish automatically" (Publishing fixes) are on `D` instead of `P` and `A`; `A` is "select all / none" everywhere. Permanent deletion in Cleanup moved from `D` to `X`. The old keys keep working for one release and show the new one in the status line.

### Added
- **TUI: narrower terminals (#220):** up to 130 columns the tabs get shorter (and when needed, the app name disappears from the bar before only the numbers are left), the "Next step" column shows only the key and the first word instead of truncated text, and the step cards on the Publishing fixes screen are in two rows. Below 100 columns the left panel is hidden, the "Running and waiting" block is on the right of the status line and the preview below the list shows only "What to do". Below 80 columns repo-doctor says what width it needs instead of a broken layout, and the screen comes back by itself once the window is widened. Snapshot tests cover 80×24, 100×30 and 160×48.
- **TUI: Publishing fixes as the branch's path (#218):** at the top, five cards side by side – Push, PR, CI, Merge and a new Sync step. Each has a status, two lines of details and a key; the current step (or failed CI) has a highlighted frame. CI checks are a table with status, duration and the job's current step (`step 4/6 · pytest`). `⏎` expands the job's steps right in the table, the summary is in the title (`2 done · 1 running · 0 failed`) and below the table it says where the status comes from. On the right is the "Next step" block (what now, what if CI fails, how not to wait: `D` automatically, `L` local merge) and the "What has happened" timeline including steps still to come. After a merge on the hosting it offers Sync (`7`), which pulls the default branch and restores files the fix stopped tracking. The footer shows only the steps that make sense in the given state; the status line says it is waiting for CI.
- **TUI: a readable prescription in Treatment (#217):** the wider prescription has one item per check: what the fix will do, below it the number of commits and the affected files, and what is left to do by hand, all without truncation. Fixes to the same file have a note that they will be combined into one. Fix variants are shown as a detail of the item ("variant 1 of 2") and are switched with the `v` key. Below the fixes is a "Cannot be fixed automatically" section with a reason for each finding, and a "What will happen" block with the branch, number of commits, files and two ways forward (`⏎` branch only, `D` all the way to merge). Fix warnings (secrets stay in history, file after merge) are wrapped below the diff, and the status line reminds you that nothing changes until you confirm.
- **TUI: repo card organized by what to do with a finding (#216):** the header has two lines – score with breakdown (`why: 2 ▲ −50  4 ◆ −36  4 ● −12`), branch, remote and visibility; CI, branch protection, alerts, open PRs, languages and the last commit. Findings are grouped into "✓ Fixed by treatment", "✎ Manual", "⚙ Hosting settings" and "· To review", each with a short description (`GitHub token · deploy.sh:2`); `alt+g` switches to grouping by category. The diagnosis has a "fix" line and the sections "Why it matters", "What treatment does" and "What is left to you", with actions for the selected finding below it. The footer shows the number of fixes and the file of the selected finding. Descriptions of checks with an automatic fix have new sections "What treatment does" and "What is left to you" (in Czech and English), and a test guards their completeness.
- **TUI: the overview says what to do next with a repo (#215):** a new "Next step" column derived from the repo state (`f treatment · 4 fixes, 2 secrets manual`, `p publish · PR #41 waiting for CI`, `commit changes, then f treatment`). Hosting and visibility share one column; activity is shown only when the next step fits in full. The "What now" line also counts branches waiting for push, PRs waiting for CI and failed CI. The "Running and waiting" block at the top of the left panel replaces Notifications; in a narrower terminal it is a line above the list. Filters in the left panel show keys and state (■/□). The preview of the selected repo has "Why such a low score" on the left with a "✓ treatment" / "manual" mark on findings, and "What to do" on the right with actions and the repo's progress. Below the list it says how many repos the filter hid. The cursor skips group headers, which collapse with the `z` key. Fix branches are detected after a scan in a thread, from refs only.
- **TUI: a shared screen skeleton (#214):** at the top a permanent bar with tabs and their numbers (`0 Overview`, `1 Folders`, `2 Hostings`, `3 Remote`, `6 Cleanup`, `7 Sync`, `5 Export`, `4 Settings`, `8 Tools`) plus connection status and scan time. Below it breadcrumbs (`Overview › repo › Treatment`) and, for a repo, its progress `✓ scan ── ● treatment ── ○ push ── ○ PR ── ○ CI ── ○ merge`; in the overview, a "What now" line. Above the keys is a status line with the result of the last action and scan progress; a popup notification remains only for errors and long texts. The footer has the screen's actions on the left with one highlighted main action, and always `esc back`, `? help`, `ctrl+p commands` on the right. The new key `0` goes to the overview. In a narrow terminal the tabs get shorter and the repo progress shrinks to symbols.
- **Treatment from the command line and more fixes (#196):** `repo-doctor fix [REPO] [--only …] [--variant …]` scans the repo offline, prints a preview of the fixes and with `--apply` writes them to a new branch (same rules as treatment in the TUI, nothing is pushed). Newly fixable: `committed-artifacts` (stop tracking + `.gitignore`, even thousands of files at once), `line-endings` (`* text=auto` and conversion to LF), `docker-hygiene` (`USER 65534:65534` in the final stage), `compose-risks` (database port only on `127.0.0.1`), `dependency-bot-missing` (Dependabot on GitHub, Renovate elsewhere), `lint-config-missing` (`ruff.toml`, `biome.json`) and `runtime-unpinned` (`.python-version`, `.nvmrc`). For `conflict-markers`, `broken-symlinks`, `ADD` from a URL and the other compose rules, the check description explains why there is no fix.
- **Check `gitmodules-gitattributes` – suspicious `.gitmodules` and `.gitattributes` (#173):** reports submodules with a URL starting with `-` or using the `ext::` protocol, with a name or path containing `..`, absolute or leading into `.git/` (HIGH), `file://` URLs and `update = !command` (MED), and custom `filter=`, `diff=` and `merge=` drivers in `.gitattributes` (except `lfs` and git's built-in drivers) – MED when the driver is configured in the git config, otherwise LOW. Nothing is cloned or run.
- **Security settings of the repo on the hosting (#172):** four new hosting checks. `forge-branch-rules` finds out what default branch protection actually enforces (classic protection and rulesets): allowed force push and deletion (MED), missing required review and CI, admin bypass and unprotected tags (LOW). `forge-security-features` reports disabled Dependabot alerts and, for public repos, disabled secret scanning and push protection. `forge-actions-settings` reports default write permissions for `GITHUB_TOKEN`, PR approval from workflows and the weakest approval of runs from forks. `forge-access` reports deploy keys with write access, webhooks over `http`, without certificate verification or without a secret, and outside collaborators with write access. Only repo admins can see the settings – without these permissions the checks are skipped with a reason and the requests are not sent at all. Gitea/Forgejo and GitLab: branch and tag protection, deploy keys and webhooks; the rest is skipped with a reason. The README has a table of the required permissions.
- **Code scanning alerts:** `forge-security-alerts` also counts open code scanning alerts on GitHub.
- **Check `unsigned-commits`:** locally and without network, reports unsigned commits on the default branch and unsigned tags when the repo has adopted signing (part of it is signed) or when the hosting requires it (LOW). The signature is not verified, it only checks whether the commit has one.
- **New check `personal-data` – your own personal data in the repo (#167):** looks for terms you define in the `my_terms` option (name, login, machine and server names), in files and in added lines across the whole history, absolute paths into the home folder (`/home/<name>/…`, `/Users/<name>/…`), GPS coordinates in image EXIF and the author in the metadata of PDFs and Office documents. The output is always masked (`n***`), severity MEDIUM in a public repo, otherwise LOW. `my_terms` can be set in the TUI (Settings) and only the global configuration knows it, not `.repo-doctor.toml`. Metadata is read without extra libraries and with size limits.
- **Static analysis – new rules and checks (#170):** `python-risks` now reports SQL built from variables in `execute()`, MD5/SHA-1 for passwords, the `random` module for tokens and passwords, `tarfile.extractall()` without `filter=`, Jinja2 `autoescape=False`, paramiko `AutoAddPolicy`, `ssl._create_unverified_context`, a hardcoded `SECRET_KEY` and binding to `0.0.0.0` (LOW). `js-risks` reports CORS with `*` together with credentials, JWT with the `none` algorithm and `child_process` with `shell: true`. `shell-risks` also reads scripts without an extension based on the shebang. The new check `trojan-source` looks for text direction control characters (MED) and invisible characters (LOW) in source code, and the new check `code-risks` covers basic patterns in PHP, Go, Java/Kotlin, Ruby and C# (command injection, disabled TLS, `eval`, `unserialize`). All without external tools, Python via `ast`, the rest with linear regexes.
- **ci-security also checks workflows from the default branch (#174):** when you are on another branch, workflows from the default branch (preferably `origin/main`) that differ from the working tree are checked too – `pull_request_target`, `workflow_run` or `schedule` run them in exactly that form. The finding starts with "on default branch main:" and no fix is offered for it. Other file checks (dependencies, static analysis) still evaluate only the current checkout; `secrets-history` searches for secrets on all branches.
- **Check `autorun-files` – files that run code when the repo is opened (#160):** reports VS Code tasks with `runOn: folderOpen`, risky options in `.vscode/settings.json` (program paths, terminal environment, disabled protection), dev container commands (`initializeCommand` runs on the host), `.envrc` for direnv, hooks and `statusLine` in `.claude/settings.json` and MCP server commands in `.mcp.json` (MED). Instructions for AI assistants (`AGENTS.md`, `CLAUDE.md`, `.cursorrules`…) are shown as informational (LOW). Files are only read, nothing is run; the message shows a shortened command without credentials and secrets.
- **ci-security watches more GitHub Actions abuse patterns (#168):** `curl … | sh` in `run:` steps, writing untrusted variables to `GITHUB_ENV`, `GITHUB_PATH` and `GITHUB_OUTPUT`, `secrets: inherit` for a called workflow from another repo, unpinned called (reusable) workflows, `actions/checkout` without `persist-credentials: false` in workflows that run on third-party code or upload artifacts, images without a digest in `container:`, `services:` and `docker://`, downloading artifacts in `workflow_run` without verifying their origin, checkout of PR code on `issue_comment`, and `dependabot.yml` without the `github-actions` ecosystem.
- **ci-security also checks GitLab CI, Woodpecker and Drone (#165):** for `.gitlab-ci.yml` (including local `include:`) it reports images without a tag or with `:latest`, `include:` from another project, URL or component without a pinned version, secrets printed to the log, `curl | sh`, and variables controlled by the MR author (`CI_MERGE_REQUEST_TITLE`, `CI_COMMIT_MESSAGE` …) inserted into a script without quotes. For `.woodpecker.yml`, `.woodpecker/` and `.drone.yml`: unpinned images and plugins, `privileged: true` and `curl | sh`.
- **Vulnerable and compromised action versions:** `deps-vulnerable` also asks OSV.dev, in the same query, about actions from workflows (the GitHub Actions ecosystem) and reports e.g. `tj-actions/changed-files@v45`. A series tag (`@v45`) is reported only when no fix was released in the same series.
- **`env-committed` knows more sensitive files (#164):** now reports `.pypirc`, `.aws/credentials`, `.npmrc` with a token (`_authToken`, `_auth`; a `${NPM_TOKEN}` reference is fine), `.docker/config.json` with an `auth` entry, WireGuard configs with `PrivateKey`, kubeconfig (`kubeconfig`, `*.kubeconfig`, `.kube/config`), shell history (`.bash_history`, `.zsh_history`, MEDIUM), and databases and dumps above a size threshold (`*.sqlite`, `*.db`, `*.dump` from 64 kB as MEDIUM, `*.sql` from 1 MB as LOW; not `migrations/` and `schema/`). Terraform state (`*.tfstate`, `*.tfstate.backup`) and kubeconfig are reported in every repo, not just public ones – the secrets in them are always in plain text. For unambiguous types the fix adds a general pattern to `.gitignore` (`*.tfstate`, `*.kdbx`, `.pypirc`…) so that another such file does not get into git.
- **Check `iac-risks` – Kubernetes, Terraform and Ansible (#171):** Kubernetes manifests (recognized by `apiVersion` and `kind`, Helm templates line by line) with `privileged`, `hostPath`, `hostNetwork`, `hostPID` (MED), running as root and without `resources.limits` (LOW); Terraform with ingress from `0.0.0.0/0`, public buckets (MED) and a secret in a variable's default value (HIGH); Ansible with a password outside the vault (MED) and a task with a password without `no_log` (LOW). Read-only, YAML with limits against malicious input.
- **`compose-risks` and `docker-hygiene` watch more (#171):** Compose now reports a password in `environment:` (HIGH), `pid: host`, `seccomp:unconfined`, a mounted host root (MED) and images without a tag (LOW); Dockerfile `chmod 777`, `EXPOSE 22` (LOW) and downloads without certificate verification (`curl -k`, `--no-check-certificate`). Deeply nested YAML in Compose is now skipped instead of being parsed slowly.
- **The secret scanner knows more providers (#162):** without `gitleaks`, the built-in rules now find Stripe keys (`sk_live_`, `rk_live_`), Google API and Google Cloud service account keys, Azure (storage key and connection string), DigitalOcean, npm (`npm_…` and `_authToken` in `.npmrc`), PyPI, Slack `xapp-`, Discord (bot token and webhook), Telegram, SendGrid, Twilio, Mailgun, Tailscale, Hugging Face, age private keys and `auth` credentials in `.docker/config.json`. The filter for obviously made-up values applies to them too.
- **Check `git-config-risks` – risky settings in the local `.git/config` and active hooks (#161):** repo-doctor neutralizes these options in its own git calls, but regular `git` uses them. Now reports a password or token in a remote URL (HIGH, the URL always without the credentials part), `http.sslVerify = false`, options that run commands in the local config (`core.fsmonitor`, `core.sshCommand`, `core.pager`, `core.editor`, filters, `diff`/`merge` drivers, `credential.helper`) and `credential.helper = store` (MED), `core.hooksPath` and active hooks in `.git/hooks` not installed by repo-doctor, pre-commit or git-lfs (LOW). The config is only read; for a repo that exists only on the hosting the check is skipped.
- **Check `supply-chain` – supply chain risks (#169):** reports dependency confusion (`--extra-index-url` in `requirements` and `pip.conf`, `index-strategy = "unsafe-…"` in uv, unscoped packages from a private npm registry), tampered lockfiles (`resolved` in `package-lock.json` / `yarn.lock` outside the official registry and the registries from `.npmrc`, missing `integrity`, `uv.lock` with an undeclared index), a registry over `http://`, `requirements*.txt` without hashes (LOW), committed executable binaries (`.jar`, `.so`, `.dll`, `.exe` … outside test data and Gradle/Maven wrappers) and `curl | sh` in `Makefile` and `package.json`.
- **Unsupported base images and runtimes:** `docker-hygiene` now reports `FROM` with a tag but no digest (LOW), base images without security updates (`python:3.8`, `node:16`, `ubuntu:18.04`, `debian:buster` …) and `RUN curl … | sh`; `runtime-unpinned` reports a pinned Python or Node.js version that is no longer supported (`.python-version`, `.nvmrc`, `engines` …). End-of-life data is bundled (`data/eol.json`) and works offline.
- **Malicious packages are always HIGH:** `deps-vulnerable` reports OSV `MAL-…` records as HIGH, even when OSV states a lower severity or the details cannot be downloaded.
- **Dependencies in more ecosystems (#166):** `deps-vulnerable` and the SBOM now read `composer.lock` (Packagist), `gradle.lockfile`, `gradle/libs.versions.toml` and `pom.xml` with a fixed version (Maven), `Gemfile.lock` (RubyGems), `packages.lock.json` (NuGet), `Pipfile.lock`, `bun.lock` and `pubspec.lock` (Pub), and query OSV.dev about them. `deps-lockfile-missing` reports a missing `Pipfile.lock` and, for applications, `composer.lock`, `Gemfile.lock` and `pubspec.lock`; `deps-lock-drift` also compares `Pipfile`, `composer.json`, `Gemfile`, `pubspec.yaml` and `bun.lock`; `dependency-bot-missing` knows PHP, Ruby, JVM, .NET and Dart manifests. Outdated versions, licenses and abandoned packages remain limited to PyPI and npm (licenses also crates.io) – the new ecosystems are silently skipped there.
- **The secret scanner also sees places it used to skip (#163):** commit messages and tag annotations, all stashes (including untracked files from `git stash -u`), commits outside branches – in the reflog after `commit --amend` or a deleted branch, and even completely unreachable ones – as well as Jupyter notebook cells (source and outputs) and `Authorization` headers and cookies in `.har` records. In test fixtures (`fixtures/`, `testdata/`, `__snapshots__/`) nothing used to be reported; now secrets with an unambiguous format (private key, provider tokens) are reported there, while the generic rules are still skipped. Archives and files over the size limit that the scanner does not search are reported as an incomplete scan.

### Changed
- **The score separates a serious problem from minor ones (#197):** a repo with a HIGH finding (secret, vulnerability…) scores 1–39, a repo with only MED/LOW findings scores 40–100. Deductions for MED and LOW add up with diminishing effect, so even many minor issues cannot push a repo below 40; previously, real repos without a single HIGH got 19–26 points. `no-remote` is LOW for a repo with fewer than 20 commits (previously always MED), `gitignore-incomplete` is MEDIUM only when an unignored `.env` actually sits in the working tree, and `dist/` is required for Python only in a package (`[build-system]` or `setup.py`).
- **An incomplete security scan is MEDIUM (#174):** when the secrets scan hits the time limit or cannot go through archives and large files, the `scan-incomplete` finding has MEDIUM severity in the Security category (previously LOW in Maintenance), and the overview shows "incomplete scan" next to the repo name. A repo with no findings and an incomplete scan therefore no longer looks clean. Incompleteness only in the listing (static analysis over 50 findings, `email-exposure`) and for large files in history stays LOW.
- **The column with the commit count for the last 30 days is called LAST MONTH** instead of the cryptic "30 D".

### Fixed
- **Small issues from a repeated review (#213):** with `gitleaks`, a classic `ghp_…` token is no longer reported as "GitHub fine-grained token" (gitleaks rule names are translated through an explicit table), and in `.env` a password in a connection string, `.npmrc` with a token and Docker `auth` are reported too – gitleaks lacks these rules, so the built-in scanner adds them. When combining `.gitignore` fixes, treatment skips a pattern already covered by another line (`.env` and `/.env`). The report footer (Markdown and HTML) also mentions `repo-doctor fix`.
- **CI status on GitHub with a fine-grained token (#200):** a fine-grained token can never read check-runs (GitHub allows them only for GitHub Apps), so for a private repo the CI status was always unknown and merge was not offered. Now the status is taken from Actions runs (`actions/runs?head_sha=`) and from commit statuses; it is unknown only when nothing can be read. The "Publishing fixes" screen, the "heal and carry through to merge" workflow and the empty CI progress view (`v`) say which permission is missing, and `forges test` warns when the token cannot read Actions runs. The README lists *Commit statuses* among the minimum permissions as well.
- **Treatment templates (#197):** the README suggests the install command for the package manager used in the repo (`pip install -r requirements.txt`, `poetry install`, `pnpm install`…), not always `uv sync`. The generated `.pre-commit-config.yaml` and CI workflow have actions and hooks pinned to a commit SHA with the version in a comment, as `ci-security` requires. `js-risks` finds `child_process.exec("ls " + x)` and `exec("…".concat(x))`. The description of the `deps-unpinned` check explains why a `>=` range in `requirements.txt` is not reported.
- **One secret = one finding (#195):** a secret that is still in a file is no longer also reported separately by `secrets-history` – instead, the `secrets-tree` finding states the commit since which it has been in history (`in_history_since`). A finding from another check that describes the same secret on the same line (`ENV`/`ARG` in a Dockerfile for `docker-hygiene`, a secret in a Terraform variable or a password outside the vault for `iac-risks`, `SECRET_KEY` for `python-risks`) is merged into the tree finding (`also_reported_by`), so the number of HIGH findings and the score match the real problems. Merging happens after the allowlist, fingerprints do not change and existing entries remain valid.
- **Treatment of `env-committed` no longer deletes `.env` from disk after merge (#198):** a commit that stops tracking the file deletes it from disk on fast-forward. Local merge (TUI and `publish merge-local`), Sync (TUI and `sync`) and MCP `sync_ff` restore such files (deleted from git and also ignored) from the original commit right after the fast-forward – as untracked, with owner-only permissions, never over an existing file – and the dialog lists them beforehand. The fix text truthfully says what will happen, and both the commit and the PR description contain the command `git show <commit>:.env > .env` for restoring after a merge with other tools.
- **Small TUI issues (#199):** treatment in the footer and in the confirmation counts only commits that will actually be created (a fix that changes nothing is not counted), and texts about the number of commits no longer use the wrong grammatical case after a preposition. After treatment, "Publishing fixes" opens right away. The "Publishing fixes" header counts extra commits against the default branch. The card of a repo without a remote says "repo has no remote", and in the diagnosis longer field names (`fixed_in`) are separated from the value. `g`/`G` in the overview jump to the first/last repo, not to a group header. Findings from gitleaks have translated rule names like the built-in scanner, and the note "Other ci-security findings must be fixed manually" appears only when some fixable ones actually remain.
- **Treatment: a fixable finding without a fix has a reason (#201):** a finding marked "✓ fixable" for which treatment produced no fix (e.g. `deps-vulnerable`, when the fixed version is a major version higher and the parent package requires the old series) used to end up on the "No automatically fixable findings" screen. Now it is in the treatment list as "✗ … cannot be fixed" with a reason, is not counted as fixable and loses the mark in the overview and on the repo card. `email-exposure` with a noreply address already set and `prepush-guard` with a custom hook or a `.pre-commit-config.yaml` where the block cannot be safely appended do not get the "fixable" mark at all. MCP `fix_branch` returns the reason in that case. The `fixable` field in the JSON report has a description in the schema.
- **Treatment: fixes to the same file are combined (#192):** when `env-committed` and `gitignore-missing` were selected together, the `gitignore-missing` fix was lost (the `.gitignore` created by the first fix contained only sensitive files). Now a `create` on a file that an earlier fix in the same branch created is combined: ignore files get the missing lines, and `.pre-commit-config.yaml` from `precommit-missing` and `prepush-guard` contains both sets of hooks, in any order. A selected fix that changed nothing is listed in the treatment result ("No change, the file is already fine: …") – in the TUI, in the "heal and carry through to merge" workflow and in MCP.
- **Unparsable files no longer look clean (#191):** `python-risks` used to silently skip a file with conflict markers or a typo, even if it contained `eval`, `shell=True` or `verify=False`. Now such a file goes through a line-by-line fallback search for the worst patterns and is reported as `scan-incomplete` (the "unparsable" part, with a list of files). Templates (`{{ … }}`, cookiecutter) are skipped without a finding, Python 2 goes only through the fallback search. Invalid YAML is reported the same way by `compose-risks`, `ci-security` (workflows, GitLab CI, Woodpecker, Drone) and `iac-risks` (Kubernetes manifests and Ansible files).
- **Truncated English translations (#194):** the `broken-symlinks` and `broken-links` messages in English ended before the link target ("The symlink points to "). The cause was an unescaped quote in `locale/en.po`: the parser took only the text up to it, and `i18n_tools` then dropped the rest. `i18n_tools` now refuses to overwrite a file with such a line, and `--check` reports it. A test ensures that every translation has the same `{…}` variables as the original (exceptions are listed). The `uncommitted` and `line-endings` messages no longer get plural forms wrong ("1 untracked files", "1 file use CRLF").
- **Secrets scan with `gitleaks` installed (#193):** files over `limits.max_file_kb` are now reported as an incomplete scan even with `gitleaks` (it gets the `--max-target-megabytes` limit), and a secret in a stash is reported as a stash, not as a commit from a branch. Tests give the same result with `gitleaks` in `PATH` and without it, and the `gitleaks` path has its own tests. The `hide_fake_secrets` option only affects findings from `gitleaks` (the built-in rules do not treat made-up values as secrets), and the check descriptions now say so.
- **The overview scrollbar covered the last column:** the triage table ends before the scrollbar with a gap, and no numbers or group separators sit under it anymore.

## [0.4.7] – 2026-12-13

### Changed
- **The overview shows what problem a hosting has:** instead of "⚠ hosting problems: GH (Hostings, 2)", the top bar shows the problem itself, e.g. "⚠ GitHub: hosting does not know repo … – 1 repo (someone/proj)", and the number of others. The cryptic key in parentheses is gone; the notification after a scan says "key 2".
- **VISIBILITY column in the overview:** between HOSTING and ACTIVITY there is a new column with the text public / private / unknown (the hosting did not return it) / — (repo without a hosting). It replaces the unexplained ◉ and ○ icons in front of the hosting name.
- **Platform name instead of an abbreviation:** the HOSTING column, the left panel and grouping by hosting show GitHub, Forgejo, Gitea or GitLab instead of the name from the configuration (e.g. "GH"). If two hostings of the same type are connected, they keep their configuration name so they can be told apart.
- **ACTIVITY instead of a pulse chart:** the PULSE · 30 DAYS column, "pulse" in the top bar and in the repo detail were charts scaled relative to a single repo – they could not be compared, no number could be read from them, and low activity blended with none. The ACTIVITY column now shows the age of the last commit (today, yesterday, 6 d ago, 3 wk ago, 5 mo ago) and the number of commits in 30 days; a repo over the "no pulse" limit is highlighted. The top bar shows "active 8/23 · no pulse 4", the repo detail shows the last commit and the number of commits in 30 days. The "activity" sort puts repos with the most recent commit on top.

### Fixed
- **The overview table header was shifted one character to the right** relative to the rows, so the column names did not sit above the values.
- **Pacman warning "directory permissions differ … filesystem: 755 package: 755" on install and upgrade on Arch:** nfpm 2.47 also wrote the Go directory flag (`os.ModeDir`) for directories into the `.pkg.tar.zst` package, and pacman then reported different permissions for every directory even though they did not differ. Packages are now built with nfpm 2.49.2, which writes directories correctly.

## [0.4.6] – 2026-12-12

### Fixed
- **Hosting-only repos were not downloaded on Arch:** the built application passed `LD_LIBRARY_PATH` with its bundled libraries to git and all other programs. The shell that git runs for authentication (credential helper, SSH) then got the old `libreadline` from the build instead of the system one and, on a system with a newer version (bash 5.3 on Arch), crashed (`undefined symbol: rl_trim_arg_from_keyseq`), so no repo from the hosting was cloned. Subprocesses now get the user's original `LD_LIBRARY_PATH`.
- **The GIT column in the overview was too narrow:** a state like `hosting only` or `~3 ↑2 no remote` was truncated and could not be read. The column is now twice as wide (20 characters); on a narrow terminal the overview hides PULSE and HOSTING first, as before.
- **gitleaks reported test data as secrets:** made-up values in tests are now assembled only at runtime, and occurrences in older history are listed in `.gitleaksignore`, so scanning the repo itself reports no false secrets.

## [0.4.5] – 2026-12-04

### Added
- **Scanning repos that exist only on a hosting (#144):** the scan used to go through local clones only – it did not see repos on GitHub, Forgejo or GitLab without a local clone, even when it had a token for them. Now it clones them into a cache (`~/.cache/repo-doctor/mirrors/`), the next scan only fetches new changes, and they go through the same checks as a local clone except those about local work. In the TUI and reports they are marked "hosting only", and treatment, sync, cleanup and push are not offered for them. Hosting settings: `scan_remote` (on by default), `scan_forks` (off by default), `scan_max_mb` (500 by default); `repo-doctor scan --local-only` skips them. Cloning uses an SSH key or a credential helper; the hosting token is not passed to git.

### Changed
- **The weekly dependency update** creates the commit through the GitHub API (signed) and documents that GitHub Actions must be allowed to create PRs for the PR to be opened.

### Fixed
- **Hosting problems were invisible in the app:** the Hostings screen reported "✓ sees N repositories" even when the hosting denied access to some repos (e.g. an organization does not allow a long-lived fine-grained token) or hosting-only repos could not be downloaded; the TUI showed only the number of warnings without any text. The scan now collects problems per hosting (unreachable hosting, denied access including the reason from the hosting, unknown repo, repo that cannot be downloaded, repo over the size limit) – the Hostings screen shows them for the given hosting, the overview top bar points to them, and a notification pops up after the scan.
- **Hosting scan "token has no access to the repo" without a reason (#144):** GitHub returns an explanation in the 403 body (e.g. an organization rejects a fine-grained token valid for more than 366 days), but repo-doctor discarded it. The reason from the hosting is now in the message of the `forge-unknown-remote` finding and in the skipped hosting checks; the check's documentation describes the limitations of fine-grained tokens.
- **Relative folder in the configuration (#144):** `[[roots]] path = "projects"` was resolved against the directory repo-doctor was started from – when started anywhere other than the home directory, no repo was found, and therefore nothing on the hosting either. A relative path is now resolved against the home directory; TUI forms and command-line arguments save an absolute path (home as `~`).

## [0.4.4] – 2026-11-30

### Added
- **Hosting token in a file with mode 600** (`token_source = "file"`, `~/.config/repo-doctor/tokens/<name>`): on a server without a keyring (Secret Service), the token can be entered directly in the hosting form. If it cannot be saved to the keyring, the token is automatically saved to a file, the source switches to `file` and the TUI says so. The file is deleted together with the hosting; reading refuses a file with permissions wider than 600.

## [0.4.3] – 2026-11-25

### Added
- **Weekly update check:** the `dependency-updates.yml` workflow regenerates the dependency locks every Monday, verifies them and opens a PR; Dependabot keeps the GitHub Actions up to date.

### Changed
- Updated locked dependencies (`requirements-dev.txt`, `requirements-build.txt`; among others typer 0.29, pydantic 2.14.4, pyyaml 6.0.4, syrupy 7, pytest-asyncio 1.5) and GitHub Actions (checkout 7, setup-python 7, upload-artifact 7.0.2, download-artifact 8.0.2).

### Fixed
- **Repo card keeps the cursor on the finding after the editor closes (#135):** the fix from #127 only remembered the selected finding, but the highlighted tree row jumped all the way to the top after a redraw. The cursor now returns to the same finding (and after opening the card it sits on the first finding, not on a category header).
- **The app froze during a scan (#134):** the hosting token from the keyring (or `token_cmd`) was fetched on the UI thread and blocked it for seconds or longer. Hostings are now connected outside the event loop.

## [0.4.2] – 2026-11-11

### Added
- **Arch Linux package:** releases now include `repo-doctor-VERSION-1-x86_64.pkg.tar.zst` for the shared pacman
  repository. Installation and updates go through `pacman`; the AUR
  (`repo-doctor-bin`) stays. The release workflow tries installing it in an Arch Linux container.

### Fixed
- **False secret findings from gitleaks:** with `gitleaks` installed, obviously made-up values were reported too
  (`sk_live_AbCdEf…`, `glpat-AbCdEf…`, `AIzaSyA-1234…`, `api_key: 9f8e7d…`), which the built-in scanner discarded.
  The same filter now applies to gitleaks findings as well (only the shape of the value: sequences, alternating sequences, periods, shortened
  examples; a real weak password like `Company123456` and private keys are still reported). The report shows the number of hidden
  values; the filter can be turned off with `hide_fake_secrets = false` (global configuration only).
- **Outdated texts in the app and README:** the Hostings screen no longer claims that repo-doctor changes nothing on the hosting
  (PR/MR and merge from Publishing fixes do write, after confirmation). The Settings help no longer mentions the removed appearance option.
  The README no longer lists the removed `b` key for the left panel (the panel appears from a width of 100 columns).
- **Repo card keeps the selected finding after the editor closes (#127):** redrawing the card on resize or
  theme change always selected the first finding and expanded every category. It now remembers the selected
  finding (by fingerprint) and which categories are collapsed.
- **Settings no longer freeze or burn CPU (#126):** the `*:focus`, `*:hover` and `*:focus-within` CSS rules made
  Textual recompute the styles of the whole screen on every focus change and mouse move (~290 recalculations
  per tab press). They were replaced by targeted selectors.
- **MCP server sees the allowlist and app scans without a restart (#128):** the long-running server now watches
  `config.toml` and the last scan result and reloads them when the app (TUI) changes them; an invalid,
  half-written config keeps the last valid settings.

## [0.4.1] – 2026-11-07

### Changed
- **Triage by the most severe finding (#73):** the overview shows all repos in groups HIGH / MED / LOW /
  NO FINDINGS. The "No pulse" group was removed; pulse is just a column on the right and in the header. The score color matches the group.
  In the JSON report, `repos[].band` has new values (`high`, `medium`, `low`, `none`, `unchecked`), `schema_version` is 2.
- **MCP sees only watched folders (#38):** `[mcp] restrict_to_roots` (on by default) stops `scan` from scanning repos at
  arbitrary paths and hides repos outside watched folders in the tools. `false` restores the previous behavior.
- **UI (#89):** a single theme with a black background and green (`#00aa00`) borders and text; removed the
  light/dark theme toggle (`t`) and the Appearance option in Settings. The overview no longer greys out when you return to the window.
  Removed the `b` key for hiding the left panel (the panel still hides itself on a narrow terminal).
  The scan progress animation runs only in the right, not yet filled part of the bar. The overview's bottom bar
  also shows Settings. The `ui.theme` and `ui.show_sidebar` keys in old configurations are ignored.

### Added
- **MCP server settings in the TUI (#38):** Settings (`4`) has a section "MCP server for AI assistants" – network
  (`[mcp] network`), restriction to watched folders (`restrict_to_roots`), individual writes (`writes`) and buttons
  for copying the connection into Claude Code / Claude Desktop. The help and `repo-doctor mcp --help` say where
  MCP is configured.
- **Writes over MCP (#38), off by default:** `fix_branch` (fix branch), `allowlist_add`,
  `sync_ff` (fast-forward only) and `publish_fix` (push of the fix branch + PR/MR). Each is enabled separately; a disabled one
  is not registered at all; without `confirm=true` it returns only a preview; never force, merge or writes outside watched folders.
- **Treat and carry through to merge (#70):** in treatment, `P` instead of `⏎` treats the selected problems of the repo and in the background
  the app carries on with push → PR → waiting for CI → merge, and **only after green CI**. On a CI failure, CI not started,
  a conflict or a rejection by the hosting, the workflow stops; the branch and PR remain and `A` on the Publishing fixes screen
  continues where it left off. The hosting is verified before the branch is created.
- **Notifications block on the overview (#70):** below the folders in the left panel, running workflows and the last five
  treatment events (stored in `inbox.json`); `⏎` / click opens the Publishing fixes screen of that repo, `N` marks everything
  as read. A workflow error also arrives as a desktop notification.
- **Fixing vulnerable dependencies directly in repo-doctor (#71):** treatment (`f`) rewrites a vulnerable
  dependency in `uv.lock` / `package-lock.json` to the lowest fixed version according to OSV and saves it to a new
  branch. It needs no `uv`, `npm` or other program: it takes the version, link and hash from the PyPI / npm registry
  and edits the lockfile purely in Python (the output is identical to what `uv` or `npm` would produce).
  The fix is cautious – when the dependency tree would have to be resolved again, it is not offered and the manual procedure remains.
- The test `tests/test_no_external_tools.py` makes sure repo-doctor neither requires nor runs other programs
  (git is enough); optional ones are listed.
- **CI progress as a job graph (#83):** on the Publishing fixes screen, `v` switches the checks table to a graph
  modeled on GitHub Actions – jobs in columns by dependencies, connecting lines, icons and colors by state
  (running ones spin), duration and, after `⏎`, the job's steps. GitHub: jobs with steps from the API and `needs` from the workflow at the
  PR commit; GitLab: jobs by stages; Gitea/Forgejo: a flat list of commit statuses.
- **Publishing fixes screen (#69):** push, PR/MR, merge and local merge have their own page
  (`p` on the repo card; the keys `P`, `C`, `M`, `L`, `U` moved from the card to it). It shows the whole path
  of the fix branch – push → PR/MR → CI → merge – and the next key for each step. For a PR it lists
  **the individual CI checks** (GitHub check runs and statuses, GitLab pipeline jobs, statuses of
  Gitea/Forgejo) and the reason why merge is not possible yet. While CI is running, the page refreshes itself every 20 s,
  `ctrl+r` reloads it immediately, `w` opens the PR/MR on the web and `⏎` on a CI row shows the check detail.

### Fixed
- **Help for `allow_http_hosts` (#68):** the message for an `http://` hosting no longer points to a nonexistent "Settings, 7",
  but gives the Settings key from the current mapping, the field name "Hosts allowed to use unencrypted http
  (allow_http_hosts)" and the value to enter (host only, without port and without `http://`). The same text is also used by the git
  error for an `http://` remote. The *Add hosting* and *Edit hosting* dialogs on the Hostings screen now offer
  to allow http for the host on the spot (previously only the wizard did). The field in Settings shows `allow_http_hosts` and an example with an IP.
- **Watched folder dialog (race when looking up the depth suggestion):** a late result for a partially typed path no longer
  overwrites the depth suggestion for the full path (`test_folders_crud` failed on slow CI runs).
- **False secret findings for test values (#90):** the "obviously made-up value" filter no longer dilutes
  a character sequence with a fixed key prefix. Values like `sk-ant-api03-AbCdEfGh…`, `glpat-AbCd…` or
  `xoxb-1234567890-abcdefghij` in tests are therefore no longer reported as secrets.
- **No `uv` in development, CI or releases (#86):** the locks are `requirements-dev.txt` and `requirements-build.txt` with hashes
  (`pip install --require-hashes`), CI and builds run via `pip`, `uv.lock` is gone. `dev` and `build` are
  `[project.optional-dependencies]`. The CI template for Python generates `pip` instead of `uv`. Support for `uv.lock`
  in other projects remains.
- **CI on Node.js 24 (#86):** `actions/checkout` v6.1.0 and `actions/setup-python` v6 (previously v4 on Node 20),
  also in the CI templates that repo-doctor generates.
- False secret findings (#74): obviously made-up values from docs and tests (`sk-abc...xyz`,
  `123...`, `1234567890abcdef`, `abcdefgh…`, `zyxwvut…`, `zxyxzxyx…`) are no longer reported. The scanner recognizes them
  by the ellipsis `...`, a sequence of 6 or more consecutive characters and a short repeating pattern.

### Removed
- The transitional `pages` job in `release.yml` and `packaging/repo.sh`: the old standalone repo-doctor repository
  is no longer populated; packages are published only via the shared repository.

## [0.4.0] – 2026-11-01

### Changed
- **The release tag is the version number without `v`** (`0.4.0`, not `v0.4.0`): `release.yml` is triggered by a tag starting with a digit and
  checks that the tag exactly matches the version in `pyproject.toml`. Older `v0.x.y` tags remain.
- **The package repository is now the shared one**, not a standalone
  repo-doctor repository. The `.deb`/`.rpm` package switches the source by itself on update and deletes the old
  one; you don't need to do anything. After `apt remove` the shared source remains (it belongs to all apps).

### Added
- **Tree and history hygiene (#34, 1/4):** seven new checks that need no network
  and run no code from the repo: `conflict-markers` (unresolved conflict markers),
  `committed-artifacts` (`node_modules`, `__pycache__`, `.venv`, `*.pyc`, `.DS_Store`…
  in git), `broken-symlinks` (target existence is taken from the index, symlinks pointing outside the repo are only reported), `case-collisions` (paths differing only in letter case),
  `line-endings` (mixed LF/CRLF and a missing rule in `.gitattributes`),
  `submodule-state` (submodule without an entry in `.gitmodules`, leftover entry, submodule not fetched,
  `http://` / `git://` address) and `lfs-not-applied` (a file meant for Git LFS stored in full in git).
  `gitwrap.Git` gained `ls_files_stage()` and `ls_files_eol()`.
- **Project quality and health (#34, 2/4):** seven more checks purely from files, nothing
  is run: `tests-missing` (code without tests), `tests-not-in-ci` (tests exist, but CI does not
  run them), `lint-config-missing` (Python and Node without a linter or formatter),
  `runtime-unpinned` (unpinned Python or Node version), `project-docs-missing` (CHANGELOG for a repo
  with tags, SECURITY.md for a public repo, CONTRIBUTING from three authors), `dependency-bot-missing`
  (Dependabot or Renovate) and `readme-links-broken` (relative links in the README to nonexistent
  files). Code checks stay silent for repos with fewer than 5 source files.
- **Lightweight static analysis (#34, 3/4):** four security checks that only read code
  (Python is parsed via `ast`, nothing is run or imported): `python-risks`
  (`eval`/`exec`, `shell=True`, `os.system`, `pickle`, `yaml.load`, `verify=False`,
  `debug=True`, bare `except:`, debugging leftovers), `js-risks` (`eval`, composed `exec`, `innerHTML`,
  disabled TLS, `dangerouslySetInnerHTML`, `debugger`), `shell-risks` (downloaded script piped
  into a shell, `chmod 777`, `rm -rf "$VAR"/…`, script without `set -e`) and `compose-risks`
  (`privileged`, `docker.sock`, `network_mode: host`, `cap_add`, databases on all interfaces).
  Tests and vendored code are skipped; there are at most 50 findings per check.
- **Dependencies in depth (#34, 4/4):** four checks over manifests and lockfiles: `deps-lock-drift`
  (a declared dependency is missing from `package-lock.json`, `yarn.lock`, `pnpm-lock.yaml`, `uv.lock`,
  `poetry.lock` or `Cargo.lock`), `deps-unpinned` (`*`, `latest`, a bare line in `requirements.txt`,
  a git dependency without `rev`/`@ref`), `deps-install-scripts` (packages with `hasInstallScript`
  in the npm lockfile, silent with `ignore-scripts=true`) and the network-based `deps-unmaintained` (npm `deprecated`,
  PyPI "Inactive" and a last release older than 3 years). The last one uses the registry responses
  that the scan already downloads for `deps-outdated`, so no extra requests are added
  (`DepsData.registry`, `deps.registry_info()`).
- **Help in the TUI (#30):** two kinds in one screen with two tabs (switched with `Tab`).
  `?` opens help for the current screen (what it is for, how to work with it, its shortcuts,
  navigation and global shortcuts), the new `H` (action `help_all`, can be remapped) opens the full help directly:
  workflow, overview of screens, terms, security principles and all shortcuts. The texts are
  in `tui/helptext.py`, shortcuts still come from `keymap.py`; every screen has a `help_context` and a test makes sure
  that a new context is not left without text. Dialogs without their own help show the help of the screen beneath them.

### Fixed
- **Hosting label for an unconnected remote (#58):** for a repo on a self-hosted Forgejo/Gitea
  (e.g. `100.x.x.x:3000`) that is not in Hostings (2), the full IP address is shown. This is intentional
  (#37): without configuration the hosting name cannot be determined. Known services are now shown by name
  (`GitHub`, `GitLab`, `Codeberg`), the same as a connected hosting. A self-hosted hosting
  gets its name by adding it in Hostings (2).
- **Scan in the header (#57):** "x cancels scan" stayed visible even after the scan finished (the last
  redraw happened while the worker was still running). The progress indicator is now green and while a scan
  is running, black dots fly through it from right to left (randomly, even several in a column). The suffix
  "R new scan of all repos" was also removed from the header; the shortcut is in the bottom bar.
- **Tools (key 8): choosing what to install (#56):** `i` now installs only the tool under the
  cursor, `I` installs all missing ones (the previous behavior of `i`).

## [0.3.1] – 2026-10-27

### Added
- **Sending fixes: push, PR/MR and merge (#39):** after treatment the fix branch
  `repo-doctor/fixes-<date>` can be pushed, a PR/MR opened from it and merged, each step separately
  and with a preview and confirmation (default "Cancel"). On the repo card `P` push, `C` PR/MR, `M` merge
  on the hosting, `L` local merge and `U` push of the default branch; in the CLI
  `repo-doctor publish push|pr|merge|merge-local [--branch B] [--apply]` (without `--apply` only a preview).
  - Push: only the fix branch (and after a local merge the default one), never force or tags, hooks are
    not run, new commits go through the secrets check like `guard`.
  - PR/MR: GitHub, GitLab, Gitea and Forgejo, description from the commits; the token needs write access.
  - Merge on the hosting: only when CI is green (or there is none) and the hosting reports `mergeable`;
    the hosting gets the head SHA, so the merge fails if the branch changed in the meantime. The method follows
    `[publish] merge_method` (`auto` = the first one allowed in the repo).
  - Local merge: fast-forward only, the working tree does not change unless the default branch is
    checked out; works without a remote too.
  - The guarantee "never pushes" changes to "does not push without an explicit instruction"; scan, MCP server
    and treatment still send nothing. Hosting API errors now carry the hosting's own message.
- **English (#33, phase 1):** the TUI, CLI and shortcuts are available in English too. The language is chosen from the
  system (`LANG`/`LC_ALL`: cs_* → Czech, otherwise English), in Settings / `[ui] language`
  (`auto` | `cs` | `en`), with the `--lang` switch or the `REPO_DOCTOR_LANG` variable. A change
  in Settings takes effect after a restart.
- **English (#33, phase 2):** check findings (titles, messages, skip reasons),
  fix proposals and their error messages, and check documentation are in English too
  (`docs/checks/en/`, `explain` and "why it matters" on the card).
- **English (#33, phase 3):** reports (Markdown, HTML with `lang`), the
  README/CI/pre-commit/.dockerignore templates, the `pre-push` hook, and messages for hostings and tokens, network, cleanup,
  sync, updates, scheduling and notifications are in English too. Descriptions in the JSON schema are fixed
  in English (the schema is a machine contract, independent of the interface language).
- **Repo details on the card (#36):** the card header additionally shows
  - CODE: languages (share by size), number of files, size and `.git`, license,
  - DEPENDENCIES: ecosystem, package manager, direct / all dependencies,
  - HISTORY: first commit, number of commits, activity over 30 days and a year, authors, branches, last tag,
  - ON HOSTING: description, topics, stars, forks, issues, when the repo was created and the last push.

  Everything except hosting is computed offline. The details are also in the JSON report (`repos[].details`).
- **Installing optional tools (#24):** `repo-doctor tools [--install] [--yes]`
  and the **Settings › Optional tools** section show the status of `gitleaks`, `wl-clipboard`,
  `xdg-utils`, `libnotify` and the keyring. After confirmation they install the missing ones: system packages
  via `apt-get`/`dnf`/`pacman`/`zypper` (distribution from `/etc/os-release`, visibly
  in the terminal via `sudo`), and `gitleaks`, where the distribution does not have it, by downloading it to
  `~/.local/share/repo-doctor/tools` with verification of the pinned SHA-256 (8.30.1).
- The secrets scan also uses a `gitleaks` downloaded by repo-doctor.
- **Tools screen (`8`, #31):** optional tools are managed on their own screen
  instead of a section at the end of Settings. It shows the origin (system / downloaded by repo-doctor, with version),
  `i` installs missing ones, `u` updates the downloaded `gitleaks` to the pinned version and `d`
  removes it. The same in the CLI: `repo-doctor tools --update` and `--remove TOOL`.
- The TUI notes once that the secrets scan would be more accurate with `gitleaks`.

### Changed
- **Clearer labels (#41):**
  - The Overview header shows "R rescan all repos", the bar has `R scan all repos`
    and `r scan repo`.
  - Action labels in Help, the palette and the bar say what will happen ("scan all repos",
    "hide finding (allowlist)", "move to trash"…).
- **Editor choice (#40):** Settings offers the editors installed on the system, an
  "automatic ($VISUAL / $EDITOR)" option and a custom command. It explains what the editor is for (the
  `o` key on the repo card), shows which one will actually run, and warns when it is not installed.
- **One function = one shortcut (#32):** treatment is opened only by `f` (on the Overview and on the repo
  card), the repo card by `⏎`, and you go back to the Overview with `q`/`esc`. The global `1`–`3` are gone and the other
  screens were renumbered: folders `1`, hostings `2`, remote repos `3`, settings `4`,
  export `5`, cleanup `6`, sync `7`. The actions `dash_fix` and `detail_fix` were merged into
  `open_fix`. Old names in `[keys]` still work (`screen_fix` → `open_fix`,
  `screen_detail` → `open_card`, `screen_overview` is ignored).
- **Scan on startup is optional (#35):** after starting, the TUI shows the last saved result;
  it starts scanning right away only with the **Settings › Scan when the app starts** option enabled
  (`[ui] scan_on_start = true`). After the first setup in the wizard it always scans.
- **Quit is `ctrl+q` (#35):** `q` no longer closes the app, it only goes back one screen.

### Fixed
- Messages referred to old screen numbers (Folders "4", Hostings "5") from before #32.
- A graphical editor (gedit, Kate, VS Code…) is launched in the background. Previously the TUI froze until
  the editor window was closed. gedit and Kate open the finding's file at the right line.
- **The score no longer drops to 0 (#37):** below 30 points it only approaches zero, so repos with many
  serious findings still differ and the worst one is at the top. Scores from 30 up do not change. With an equal
  score, sorting is by the number of HIGH, MED and LOW findings.
- The HOSTING column for a remote on an IP address showed only the first number (`100` instead of
  `100.121.109.115`).
- The command palette showed `Ctrl+C` for the "Quit" command instead of the actual key.
- **Closing the app stops all work (#35):** a running scan is cancelled and git and gitleaks
  subprocesses (including their children) are terminated. Previously, after the TUI was closed, the process waited for
  git commands already started to finish.

## [0.3.0] – 2026-10-16

### Changed
- **Installation without Python or other runtimes (#21):** repo-doctor is released as a standalone
  application (PyInstaller, its own Python and libraries) in `.deb` (Debian/Ubuntu),
  `.rpm` (Fedora/RHEL) and AUR `repo-doctor-bin` packages, and as a tarball with `install.sh` for other
  distributions; x86_64 only. Installation via uv/pipx is no longer a supported method and was removed from the docs.
- The PKGBUILD in `packaging/aur/` is now a template for the `repo-doctor-bin` package (the built application);
  a ready PKGBUILD is attached to every release.

### Added
- Updates: the `.deb`/`.rpm` packages add a signed APT/DNF repository on GitHub Pages,
  so new versions arrive with system updates.
- `repo-doctor update [--check]`: finds a new version; it updates a tarball installation itself
  after verifying the `SHA256SUMS` signature with a key built into the application, and the checksum.
- Once a day the TUI notes a new version with instructions for the installation method
  (`[updates] check`, not checked in offline mode).
- `release.yml` workflow: the `vX.Y.Z` tag builds the application, tests the installation on Debian 12,
  Ubuntu 22.04/24.04, Fedora and Arch, creates a GitHub Release and deploys the repositories to Pages.

### Fixed
- A scheduled scan in the built application runs its binary directly (not `python -m`).

## [0.2.0] – 2026-10-14

### Added
- `repo-doctor mcp`: read-only MCP server (stdio) – tools `list_repos`, `repo_status`,
  `repo_findings`, `search_findings`, `last_scan_summary`, `scan`, `explain_check`; offline
  by default (`[mcp] network`), masked outputs, pagination.
- `email-exposure` check: your personal e-mail in the history of a public repo (masked
  `u***@user.abc`); treatment sets `user.email` locally in the repo to the hosting's noreply address.
- `ci-security` check: unpinned actions, `pull_request_target` with code from the PR, expression injection
  into `run:`, broad token permissions, secrets in the log, a self-hosted runner in a public repo;
  treatment pins actions to SHAs obtained via the GitHub API (`@<sha> # v4`).
- `duplicate-clone` check: the same remote (SSH/HTTPS, aliases) or root commit across
  watched folders, with a comparison of the clones' state; the Overview can be grouped by remote (`alt+g`).
- `license-compat` check: licenses of direct dependencies (PyPI, npm, crates.io) vs. the project's permissive
  license – strong copyleft and missing licenses; informational, not legal advice.
- `repo-doctor sbom REPO` and export from the repo card (`b`): CycloneDX 1.5 SBOM from lockfiles, without network
  (licenses from the registry cache).
- Disk cleanup: the `disk-usage` check, the **Cleanup** screen (`9`) and `repo-doctor clean`
  (preview / `--apply`) – only folders ignored by git, via the trash (freedesktop Trash), permanent
  deletion only with double confirmation; it also offers whole duplicate clones without changes.
- `prepush-guard` check and `repo-doctor guard`: a secrets guard on push – treatment adds a hook
  to pre-commit (stage pre-push), or only locally `.git/hooks/pre-push`.
- Sync: the **Sync** screen (`0`) and `repo-doctor sync` – repo state relative to the remote
  (behind / ahead / diverged) and "Fast-forward" only `git merge --ff-only` for clean repos,
  with a preview and confirmation; never a merge commit, rebase, reset or push.
- Scheduled scan: `repo-doctor schedule install|status|remove|test` and a section in Settings –
  a user systemd timer runs `scan --scheduled`, which notifies only about changes (new HIGH,
  a newly public repo with sensitive content, new vulnerable dependencies) via `notify-send`, ntfy
  or `sendmail`; text without secrets or paths. The last run is shown in the TUI top panel.
- Treatment can also do local actions without a commit (`.git/config`, hook) and fix variants.

### Security
- `http://` only for hosts explicitly allowed in `allow_http_hosts` (hostname, `*.domain`, IP,
  CIDR) – decided for each git command separately, redirects are not followed, the hosting
  token is sent over `http` only to allowed hosts. The default behavior does not change.
- New features that change files or repos (cleanup, sync, local treatment, scheduling)
  always have a preview and confirmation with "Cancel" as the default and never push; cleanup deletes only
  via the trash, sync only by fast-forward and refuses a repo owned by someone else or with custom
  filters. All git calls still run with the hardening from 0.1.4 (hooks disabled).
- The MCP server is read-only and offline by default; scheduled scan notifications
  contain no secrets or file paths; ntfy over `http` only to `allow_http_hosts`.

### Changed
- New dependencies `mcp` and `pyyaml` (MCP server, reading GitHub Actions workflows).
- The Overview can also be grouped by remote (`alt+g`: triage / folder / hosting / remote).
- Settings (`7`) has a new *Scheduled scan* section; the top panel shows the last scheduled run.
- Our own CI workflow has actions pinned to SHAs (dogfooding `ci-security`).
- The keyboard shortcut tables in the README are checked by a test against `keymap.py`.

## [0.1.4] – 2026-10-03

### Security
- A foreign repo can no longer run a program via `.git/` or local configuration during a scan, `--fetch`, `F`
  or treatment: hooks are disabled (`core.hooksPath=/dev/null`, global ones too), fetch/ls-remote/clone
  pass `--upload-pack=git-upload-pack` and do not fetch submodules, local credential helpers,
  `core.gitProxy`, `core.alternateRefsCommand`, proxies and `http.sslVerify` are neutralized.
  Helpers and SSH settings from your global configuration keep working.
- Network operations only over `https` and `ssh` (`GIT_ALLOW_PROTOCOL`); a remote with `git://`, `http://`,
  `file://`, a local path or `ext::` is not fetched and the reason is reported in Czech.

### Added
- TUI: the `F` shortcut starts a scan with `git fetch` (like `repo-doctor scan --fetch`); a fetch
  failure is reported with a notification, the translated SSH message is on the repo card. Refused in offline mode. (#15)
- Tests for the repo card, reports, and edge branches of the SSH probe and foreign-owner detection. (#13, #14)

## [0.1.3] – 2026-10-02

### Fixed
- `core.sshCommand` is also found in files included into the global/system configuration via
  `[include]` (`git config --includes`). Conditional `includeIf` by folder is not evaluated outside a repo
  – such a setting belongs in `GIT_SSH_COMMAND` or `~/.ssh/config`.
  The local configuration of inspected repos is still never read.

## [0.1.2] – 2026-10-02

### Fixed
- Git respects the global/system `core.sshCommand` (custom key, `-F` configuration);
  `-o BatchMode=yes` is only appended at the end. Order: the `GIT_SSH_COMMAND` variable →
  global/system `core.sshCommand` → `ssh`. The local `core.sshCommand` of a foreign repo is
  still never used. New option `ssh_batch_mode = false` for wrappers.
- Typical SSH errors (unknown server key, rejected SSH key, unreachable server) have
  clear Czech messages with steps for clone, connection test, `--fetch` and in the CLI; the original
  git text stays in the details.
- A repo owned by someone else (git: "detected dubious ownership") no longer produces a series of errors: no
  further git command runs in it and the score is not computed (`–`, group CANNOT BE CHECKED).

### Added
- `unsafe-ownership` check (LOW) with the steps `git config --global --add safe.directory
  <path>` – repo-doctor itself never sets `safe.directory`.
- The hosting connection test with `clone_protocol = "ssh"` also verifies SSH (`git ls-remote`).
- JSON report: `score` can be `null`, new field `untrusted_owner`, band `unchecked`.

## [0.1.1] – 2026-10-01

### Changed
- The secret fingerprint is scrypt with a fixed salt (v2) – **allowlist entries for secrets must be
  regenerated** (`repo-doctor scan . --offline --report json --only secrets-history`). (#8)
- Wizard and form dialog keys are in the shortcut registry (`wizard_finish`,
  `wizard_add_forge`, `dialog_save`) – they can be remapped and are in Help. (#2)
- The JSON report contains `finding.data`, the pulse is on one line; MD/HTML show local time with the zone. (#6)

### Fixed
- Enter in a field saves in all form dialogs. (#3)
- Triage columns adapt to the space in the panel when the left panel is enabled. (#4)
- Treatment shows complete two-line prescription items and preselects nothing on a repo with changes. (#5)
- Local/non-registry packages (poetry directory/git, npm `file:`/`link:`) are not sent to OSV. (#7)
- A `token_cmd` timeout terminates the whole process group. (#9)

## [0.1.0] – 2026-10-01

### Added
- TUI (Textual) in the "Triage" concept: Overview with bands and pulse, repo card with diagnosis,
  treatment with diff and confirmation, folders, hostings, remote repos, settings, export,
  help, first-run wizard and command palette; light and dark theme.
- 30 checks in the categories Security, Maintenance, Git state and Hosting.
- Automatic fixes (`.gitignore`, sensitive files, licenses, pre-commit, CI, README,
  `.dockerignore`) into a new branch `repo-doctor/fixes-<date>` without touching the working tree.
- Read-only hostings GitHub (incl. Enterprise), Gitea/Forgejo and GitLab; tokens from the keyring,
  an environment variable or a command.
- Markdown, JSON (schema v1) and standalone HTML reports; CLI `scan`, `explain`, `checks`,
  `forges test`, `config path|validate`.
- Shortcut remapping in `[keys]` with collision checking.
