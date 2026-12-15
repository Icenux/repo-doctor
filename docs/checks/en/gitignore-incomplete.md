# gitignore-incomplete – Incomplete .gitignore

**Category:** Maintenance · **Severity:** MED (`.env` rule missing and an unignored `.env` file present), otherwise LOW · **Automatic fix:** yes

## What the check looks for

Depending on the ecosystem it verifies (`git check-ignore`) that common entries are ignored: `.env`, `.env.*` and also `__pycache__/`, `.venv/`, `dist/` (Python; `dist/` only for a package with `[build-system]` in `pyproject.toml` or a `setup.py`), `node_modules/`, `dist/` (Node), `target/` (Rust), `*.test` (Go). The user's global excludes do not count – they are not shared with others. The finding is MED only when the `.env` rule is missing and an unignored `.env…` file (except `.example`, `.sample`, `.template`, `.dist`) actually lies in the working tree; otherwise it is prevention and the finding is LOW.

## Why it matters

Missing rules lead to accidentally committed secrets and needlessly large repositories.

## What the treatment does

1. Adds the missing rules to `.gitignore` (for example `.env`, tool directories); it does not add what existing rules already cover.

## Steps

1. The fix (`f`) adds the missing lines in a separate block with the comment `# repo-doctor: added <date>`, without duplicates.
