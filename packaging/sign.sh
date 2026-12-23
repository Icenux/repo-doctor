#!/usr/bin/env bash
# Signs the release SHA256SUMS (dist/release/SHA256SUMS.asc) with the release key.
# `repo-doctor update` uses this signature to verify the tarball before a self-update.
#
# Usage: GNUPGHOME=<keyring with the release key> packaging/sign.sh
set -euo pipefail
cd "$(dirname "$0")/.."
fpr=$(sed -n 's/^FINGERPRINT = "\(.*\)"/\1/p' src/repo_doctor/update.py)
gpg --batch --yes --local-user "$fpr" --armor --detach-sign \
    --output dist/release/SHA256SUMS.asc dist/release/SHA256SUMS
gpg --batch --verify dist/release/SHA256SUMS.asc dist/release/SHA256SUMS
