# gitmodules-gitattributes – Suspicious .gitmodules and .gitattributes

**Category:** Security · **Severity:** MED · **Automatic fix:** no

## What the check looks for

**`.gitmodules`** (the version in the index, i.e. what a clone gets):

- A URL starting with `-` (HIGH) – git may pass it on as an option, e.g. `--upload-pack=<command>`.
- The `ext::` protocol (HIGH) – runs an arbitrary command.
- A local file `file://` or an absolute path (MED) – the clone reads from disk outside the repository.
- A submodule name or path with `..`, absolute, starting with `-` or leading into `.git/` (HIGH) – writes outside the working tree, overwriting configuration or hooks.
- `update = !command` (MED) – a custom command for `git submodule update`.

Relative URLs (`../lib.git`), `https://` and SSH are fine. Unencrypted `http://` and `git://` are reported by the `submodule-state` check.

**`.gitattributes`** (all tracked ones, also in subfolders, including `[attr]` macros): custom `filter=`, `diff=` and `merge=` drivers. `lfs`, git's built-in diffs (`diff=python`, `diff=markdown`...) and built-in merges (`text`, `binary`, `union`) are not reported. The attribute alone runs nothing – the program is set by git configuration. If the driver is set in the local or global configuration, the finding is MED (git runs it), otherwise LOW. Not reported: `merge=<x>` whose only setting in the local and global configuration is `merge.<x>.driver` with the value exactly `true` or `false` (the usual `merge=ours`) – git runs nothing with it; any other command next to it or instead of it is still reported.

Nothing is cloned or run; `.gitmodules` is read with `git config --blob`.

## Why it matters

Crafted `.gitmodules` files are behind well-known git attacks (CVE-2018-11235, CVE-2018-17456, CVE-2024-32002): a forged path or name makes `git clone --recurse-submodules` write a hook into `.git` that runs right away, and a URL with a dash or `ext::` runs a command. Patched git versions refuse most of this, but older git or other tools (IDEs, CI) do not. A custom driver in `.gitattributes` is often bait: the README then says "set `git config filter.x.smudge ...`", and from then on a foreign program runs on every checkout.

## Steps

1. With someone else's repository, do not clone with submodules (`--recurse-submodules`) until you have checked `.gitmodules`; keep git up to date.
2. Fix the submodule path and URL (`git config -f .gitmodules submodule.<name>.url https://...`) and commit.
3. Do not set up a `.gitattributes` driver you do not trust; remove one that is already set: `git config --unset filter.<name>.smudge` (and `clean`, `process`).
4. If the driver is intentional and trusted, suppress the finding with the allowlist.
