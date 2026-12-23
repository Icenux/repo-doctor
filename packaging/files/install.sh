#!/bin/sh
# Installs repo-doctor from the tarball (for distributions without a .deb/.rpm package).
#
#   tar xzf repo-doctor-linux-x86_64.tar.gz && ./repo-doctor/install.sh
#
# Copies the app to ~/.local/lib/repo-doctor and creates the command ~/.local/bin/repo-doctor.
# Runs nothing as root. Updates are then handled by `repo-doctor update`.
# Uninstall: rm -rf ~/.local/lib/repo-doctor ~/.local/bin/repo-doctor
set -eu

src=$(cd "$(dirname "$0")" && pwd)
lib="$HOME/.local/lib/repo-doctor"
bin="$HOME/.local/bin"

if [ "$src" = "$lib" ]; then
    echo "repo-doctor is already installed in $lib" >&2
    exit 1
fi
mkdir -p "$bin" "$(dirname "$lib")"
rm -rf "$lib.new"
cp -a "$src" "$lib.new"
rm -f "$lib.new/install.sh"
rm -rf "$lib"
mv "$lib.new" "$lib"
ln -sf "$lib/repo-doctor" "$bin/repo-doctor"

echo "✓ repo-doctor $("$lib/repo-doctor" --version | cut -d' ' -f2) installed to $lib"
case ":$PATH:" in
    *":$bin:"*) ;;
    *) echo "Add $bin to PATH (e.g. in ~/.profile: export PATH=\"\$HOME/.local/bin:\$PATH\")." ;;
esac
