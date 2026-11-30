#!/bin/sh
# macOS: builds MullvadRelayPicker.app from this source, puts it in /Applications and
# opens it. It needs Rust (cargo) and the Xcode command line tools (swiftc).
#
#   sh install.sh
#
# An app that is built on this computer opens with no warning from macOS.
# A MullvadRelayPicker that runs is stopped first, and the old app is replaced.
set -eu
cd "$(dirname "$0")"

[ "$(uname)" = Darwin ] || { echo "install.sh is for macOS. On Linux: cargo install --path ." >&2; exit 1; }
for tool in cargo swiftc; do
  command -v "$tool" >/dev/null || { echo "$tool is not found" >&2; exit 1; }
done

sh widget/build.sh

target=/Applications/MullvadRelayPicker.app
osascript -e 'quit app id "io.github.shyal.MullvadRelayPicker"' 2>/dev/null || true
rm -rf "$target"
ditto widget/build/MullvadRelayPicker.app "$target"
open "$target"
echo "installed: $target"
