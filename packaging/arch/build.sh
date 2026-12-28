#!/bin/sh
# Local Arch package build: runs makepkg against the local repo checkout
# (committed state; commit your changes first).
#
# Prerequisites: doas pacman -S --needed go clang git vulkan-headers
# (the vendored third_party/dave archives are already in the repo).
#
# Build and install locally:
#   ./packaging/arch/build.sh
#   doas pacman -U packaging/arch/privaein-*.pkg.tar.zst
set -e
here=$(cd "$(dirname "$0")" && pwd)
repo_root=$(cd "$here/../.." && pwd)
# A previous makepkg leaves go module files read-only; make them removable.
chmod -R u+rwX "$here/src" "$here/pkg" "$here/privaein" 2>/dev/null || true
rm -rf "$here/src" "$here/pkg" "$here/privaein"
sed "s|source=(\"privaein::git+https://github.com/n3xumc0r3/privaein.git\")|source=(\"privaein::git+file://$repo_root\")|" \
  "$here/PKGBUILD" > "$here/PKGBUILD.local"
cd "$here"
makepkg -f -p PKGBUILD.local "$@"
# Keep only the freshest package files, so a later pacman -U glob cannot
# resurrect an older build.
ls -t *.pkg.tar.zst 2>/dev/null | tail -n +2 | while read -r old; do rm -f "$old"; done
