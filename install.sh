#!/bin/sh
# macOS: builds MullvadRelayPicker.app from this source, puts it in /Applications and
# opens it. It needs Rust (cargo) and the Xcode command line tools (swiftc).
#
#   sh install.sh
#
# An app that is built on this computer opens with no warning from macOS.
# widget/build.sh does the work: it quits every MullvadRelayPicker that runs and
# replaces the old app.
set -eu
cd "$(dirname "$0")"

[ "$(uname)" = Darwin ] || { echo "install.sh is for macOS. On Linux: cargo install --path ." >&2; exit 1; }
for tool in cargo swiftc; do
  command -v "$tool" >/dev/null || { echo "$tool is not found" >&2; exit 1; }
done

sh widget/build.sh
