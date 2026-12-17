# line-endings – Inconsistent line endings

**Category:** Maintenance · **Severity:** LOW · **Automatic fix:** yes

## What the check looks for

Uses `git ls-files --eol` (the index state, i.e. what gets committed). Reports files with mixed line endings (both LF and CRLF in one file) and repositories where some text files are CRLF and others LF without a `.gitattributes` rule (`text`, `eol`). `.bat`, `.cmd`, `.ps1`, `.sln`, `.vbs` and `.reg` files may legitimately use CRLF.

## Why it matters

Mixed line endings add diff noise (the whole file shows as changed), break shell scripts (a `\r` after the shebang) and cause needless conflicts between systems.

## What the treatment does

1. Adds `* text=auto` to `.gitattributes` and converts text files with CRLF or mixed line endings to LF (like `git add --renormalize`).

## Steps

1. Add a rule to `.gitattributes`: `* text=auto` (or `*.sh text eol=lf`).
2. Normalize existing files: `git add --renormalize .` and commit.
3. Fix files with mixed endings in your editor or with `dos2unix`/`unix2dos`.
4. The fix (`f`, `repo-doctor fix`) adds `* text=auto` (and `eol=crlf` for `.bat`, `.cmd`, `.ps1`… present in the repo) and converts files with CRLF and mixed endings to LF on a fix branch. Native CRLF files are stored with LF in git and keep CRLF on disk (`eol=crlf`), so the working tree stays clean after the merge. It converts byte by byte regardless of the encoding; binary files (with a NUL byte) are left alone and above 500 files it only adds `.gitattributes`.
