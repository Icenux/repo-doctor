#!/usr/bin/env bash
# Builds the standalone app (its own Python + all libraries) into dist/repo-doctor/.
#
# Usage (from the repo root, in a virtual environment with the build dependencies):
#   python3 -m venv .venv && . .venv/bin/activate
#   pip install --require-hashes -r requirements-build.txt && pip install --no-deps -e .
#   packaging/build.sh
#
# The result is a folder (PyInstaller onedir) with the executable dist/repo-doctor/repo-doctor.
# The install method marker (install-kind) is added later by the packages - see packaging/package.sh.
set -euo pipefail
cd "$(dirname "$0")/.."

rm -rf build/pyinstaller dist/repo-doctor
python -m PyInstaller --noconfirm --clean --onedir --name repo-doctor \
    --distpath dist --workpath build/pyinstaller --specpath build/pyinstaller \
    --collect-submodules repo_doctor --collect-data repo_doctor \
    --add-data "$PWD/docs/checks:repo_doctor/_checkdocs" \
    --collect-submodules textual --collect-data textual \
    --collect-submodules rich \
    --collect-submodules keyring.backends --copy-metadata keyring \
    --copy-metadata repo-doctor \
    --strip --exclude-module tkinter \
    packaging/pyinstaller/entry.py

# Quick check that the built app starts and has its data.
app=dist/repo-doctor/repo-doctor
"$app" --version
"$app" checks >/dev/null
"$app" explain secrets-history >/dev/null
"$app" --help | grep -q "Audit and maintenance" \
    || { echo "✗ unexpected --help output" >&2; exit 1; }
"$app" explain secrets-history | grep -q "## Why it matters" \
    || { echo "✗ missing check documentation (docs/checks)" >&2; exit 1; }
echo "✓ Built: dist/repo-doctor ($(du -sh dist/repo-doctor | cut -f1))"
