#!/bin/sh
# Local flatpak build for privaein.
#
# Prerequisites (once):
#   flatpak remote-add --if-not-exists --user flathub https://dl.flathub.org/repo/flathub.flatpakrepo
#   flatpak install --user -y flathub org.freedesktop.Platform//24.08 org.freedesktop.Sdk//24.08
#   flatpak install --user -y flathub org.freedesktop.Sdk.Extension.golang//24.08
#   doas pacman -S --needed flatpak flatpak-builder
#
# Build and install locally:
#   ./packaging/flatpak/build.sh
# Run:
#   flatpak run io.github.n3xumc0r3.Privaein
set -e
cd "$(dirname "$0")/../../packaging/flatpak"
flatpak-builder --force-clean --user --install-deps-from=flathub --install builddir io.github.n3xumc0r3.Privaein.json
