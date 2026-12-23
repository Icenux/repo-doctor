#!/usr/bin/env bash
# Produces the release files from the built app (dist/repo-doctor, see packaging/build.sh)
# into dist/release/:
#   repo-doctor_amd64.deb, repo-doctor.x86_64.rpm, repo-doctor-VERSION-1-x86_64.pkg.tar.zst (Arch),
#   repo-doctor-linux-x86_64.tar.gz,
#   PKGBUILD (AUR repo-doctor-bin) and SHA256SUMS.
#
# Usage: packaging/package.sh [VERSION]     (defaults to the version in pyproject.toml; needs nfpm in PATH)
# The RPM is signed when NFPM_RPM_KEY_FILE points to a private key; SHA256SUMS is signed
# later by packaging/sign.sh.
set -euo pipefail
cd "$(dirname "$0")/.."

VERSION=${1:-$(sed -n 's/^version = "\(.*\)"/\1/p' pyproject.toml | head -1)}
export VERSION NFPM_RPM_KEY_FILE=${NFPM_RPM_KEY_FILE:-}
app=dist/repo-doctor
out=dist/release
[ -x "$app/repo-doctor" ] || { echo "Missing $app - run packaging/build.sh first" >&2; exit 1; }
built=$("$app/repo-doctor" --version | cut -d' ' -f2)
[ "$built" = "$VERSION" ] || { echo "Built version $built ≠ $VERSION" >&2; exit 1; }
rm -rf "$out" && mkdir -p "$out"

# .deb and .rpm (RPM is signed only when a key is given)
config=packaging/nfpm.yaml
if [ -z "$NFPM_RPM_KEY_FILE" ]; then
    config=$(mktemp --suffix=.yaml)
    trap 'rm -f "$config"' EXIT
    sed '/^  signature:/,$d' packaging/nfpm.yaml > "$config"
fi
nfpm package --config "$config" --packager deb --target "$out/repo-doctor_amd64.deb"
nfpm package --config "$config" --packager rpm --target "$out/repo-doctor.x86_64.rpm"
nfpm package --config "$config" --packager archlinux --target "$out/"   # repo-doctor-VERSION-1-x86_64.pkg.tar.zst

# tarball: app + install marker + install script
stage=$(mktemp -d)
cp -a "$app" "$stage/repo-doctor"
echo tarball > "$stage/repo-doctor/install-kind"
echo "$VERSION" > "$stage/repo-doctor/VERSION"   # self-update uses it to refuse older releases
cp packaging/files/install.sh LICENSE "$stage/repo-doctor/"
tar -C "$stage" --owner=0 --group=0 --numeric-owner -czf "$out/repo-doctor-linux-x86_64.tar.gz" repo-doctor
rm -rf "$stage"

# PKGBUILD for the AUR (repo-doctor-bin)
sha=$(sha256sum "$out/repo-doctor-linux-x86_64.tar.gz" | cut -d' ' -f1)
sed -e "s/@VERSION@/$VERSION/" -e "s/@SHA256@/$sha/" packaging/aur/PKGBUILD.in > "$out/PKGBUILD"

(cd "$out" && sha256sum repo-doctor_amd64.deb repo-doctor.x86_64.rpm repo-doctor-*-x86_64.pkg.tar.zst \
    repo-doctor-linux-x86_64.tar.gz PKGBUILD > SHA256SUMS)
ls -la "$out"
