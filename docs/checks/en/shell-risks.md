# shell-risks – Risky patterns in shell scripts

**Category:** Security · **Severity:** MED (some rules LOW) · **Automatic fix:** no

## What the check looks for

Reads `*.sh`, `*.bash` and files without an extension that start with an `sh`/`bash`/`zsh`/`dash`/`ksh` shebang (e.g. `bin/install`, also `#!/usr/bin/env -S bash -e`) line by line (comments are skipped). Looks for: a downloaded script piped straight into a shell (`curl ... | sh`, `wget ... | sudo bash`, `sh -c "$(curl …)"`, `bash <(curl …)`, `curl … | python3 -`, also across lines joined with a backslash; quoted text after `echo` is not assessed, a `$( … )` or `` `…` `` substitution in double quotes is), `chmod 777`, `rm -rf` with a path starting with a variable (`rm -rf "$DIR"/*`) and `eval` with a variable (all MED). LOW: a script with at least 15 command lines and an `sh`/`bash`/`zsh` shebang that has no `set -e`, `set -u` or `set -o pipefail`. For generated `gradlew` and `mvnw` launchers (recognized by their name and the Gradle/Maven generator header) a missing `set -e` is not reported – the project does not write them, it copies them from the tool. Risky patterns (`curl ... | sh`, `eval`, `chmod 777`, `rm -rf` with a variable) are still looked for in them: anyone can add the generator header to a file, so it must not hide the rest of the content. A hand-written script with the same name is rated as usual.

Each finding carries its rule (`kind`, the same name as in the finding key, e.g. `pipe-to-shell`); identical findings are grouped into one row on the repo card and in the report by it, different rules stay apart.

## Why it matters

A script piped straight from the internet runs whatever the server returns at that moment. An empty variable in `rm -rf "$DIR"/*` deletes from the root. Without `set -e` a script carries on after an error and may destroy data.

## Steps

1. Save a downloaded script first, review it and verify a checksum.
2. Use `rm -rf "${DIR:?}"/*` (it fails when the variable is empty).
3. Put `set -euo pipefail` at the top of the script.
