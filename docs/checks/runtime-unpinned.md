# runtime-unpinned – Language version not pinned

**Category:** Maintenance · **Severity:** LOW (unsupported version MED) · **Automatic fix:** yes

## What the check looks for

Applies to Python and Node projects with at least 5 source files. Python: looks for `requires-python` in `pyproject.toml`, `python_requires` in `setup.cfg`/`setup.py`, `python_version` in `Pipfile`, the files `.python-version`, `runtime.txt`, `.tool-versions`, `mise.toml`. Node: `engines` or `volta` in `package.json`, `.nvmrc`, `.node-version`, `.tool-versions`, `mise.toml`.

It also reports a **pinned language version without support** (MED) – `.python-version`, `runtime.txt`, `python_version` in `Pipfile`, `.nvmrc`, `.node-version`, `engines.node` with a single series (`16`, `16.x`, `^16`; not a range like `>=16`), `.tool-versions` and `mise.toml`. End-of-life data comes from a bundled table (`data/eol.json`), so the check works offline; the table is updated with each repo-doctor release. This part applies regardless of the number of source files.

## Why it matters

Without a declared language version the project works "on my machine", while CI or a colleague gets a different version and behavior differs. Installing on too old an interpreter then ends with a cryptic error. An unsupported version no longer gets security fixes – known interpreter vulnerabilities stay open.

## What the treatment does

1. Pins the language version (`.python-version`, `.nvmrc`…) from the Dockerfile, otherwise the newest supported series.

## What is left to you

1. Check that the version matches the one you develop and test on.

## Steps

1. Python: `requires-python = ">=3.12"` in `pyproject.toml`, optionally `.python-version`.
2. Node: `"engines": {"node": ">=20"}` in `package.json` or `.nvmrc`.
3. Use the same version in CI.
4. Move from an unsupported version to a supported series and update the pin everywhere (`.python-version`, `.nvmrc`, CI, Dockerfile).
5. The fix (`f`, `repo-doctor fix`) adds `.python-version` or `.nvmrc` with the version from `FROM python:…`/`FROM node:…` in a Dockerfile, otherwise with the newest supported series that has been out for at least a year (for Node an even LTS series out for at least half a year). An unsupported version is not changed by the fix – moving to a new series needs tests.
