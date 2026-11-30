#!/bin/sh
# Builds the app into widget/build/MullvadRelayPicker.app: the menu bar item with the
# mullvad-relay-picker program in it. It does not install the app and does not
# start it. For that, see install.sh.
#
#   sh widget/build.sh              for this computer
#   sh widget/build.sh --universal  for Apple silicon and Intel in one app
#   sh widget/build.sh --zip        also widget/build/MullvadRelayPicker-<version>-macos.zip
#   sh widget/build.sh --icon       draw widget/MullvadRelayPicker.icns again, and stop
#
# The app is signed with no identity ("ad hoc"). It is not notarized.
set -eu
cd "$(dirname "$0")/.."

universal=0 zip=0
for arg in "$@"; do
  case "$arg" in
    --universal) universal=1 ;;
    --zip) zip=1 ;;
    --icon)
      work=$(mktemp -d)
      swiftc -O -o "$work/icon" widget/icon.swift
      "$work/icon" "$work/MullvadRelayPicker.iconset"
      iconutil -c icns -o widget/MullvadRelayPicker.icns "$work/MullvadRelayPicker.iconset"
      rm -rf "$work"
      echo "drew: widget/MullvadRelayPicker.icns"
      exit 0 ;;
    *) echo "unknown option: $arg" >&2; exit 2 ;;
  esac
done

# The oldest macOS that the app starts on. "Start at login" needs 13.
export MACOSX_DEPLOYMENT_TARGET=13.0
version=$(sed -n 's/^version = "\(.*\)"/\1/p' Cargo.toml | head -1)
app=widget/build/MullvadRelayPicker.app
bin="$app/Contents/MacOS"
rm -rf "$app"
mkdir -p "$bin" "$app/Contents/Resources"

if [ "$universal" = 1 ]; then
  for arch in aarch64 x86_64; do
    cargo build --release --locked --target "$arch-apple-darwin"
  done
  lipo -create -output "$bin/mullvad-relay-picker" \
    target/aarch64-apple-darwin/release/mullvad-relay-picker \
    target/x86_64-apple-darwin/release/mullvad-relay-picker
  for arch in arm64 x86_64; do
    swiftc -O -target "$arch-apple-macos$MACOSX_DEPLOYMENT_TARGET" -o "widget/build/MullvadRelayPicker-$arch" widget/MullvadRelayPicker.swift
  done
  lipo -create -output "$bin/MullvadRelayPicker" widget/build/MullvadRelayPicker-arm64 widget/build/MullvadRelayPicker-x86_64
  rm widget/build/MullvadRelayPicker-arm64 widget/build/MullvadRelayPicker-x86_64
else
  cargo build --release --locked
  cp target/release/mullvad-relay-picker "$bin/mullvad-relay-picker"
  swiftc -O -target "$(uname -m)-apple-macos$MACOSX_DEPLOYMENT_TARGET" -o "$bin/MullvadRelayPicker" widget/MullvadRelayPicker.swift
fi

cp widget/Info.plist "$app/Contents/Info.plist"
plutil -replace CFBundleShortVersionString -string "$version" "$app/Contents/Info.plist"
plutil -replace CFBundleVersion -string "$version" "$app/Contents/Info.plist"
cp widget/MullvadRelayPicker.icns "$app/Contents/Resources/MullvadRelayPicker.icns"
codesign --force --sign - "$bin/mullvad-relay-picker"
codesign --force --sign - "$app"
echo "built: $(pwd)/$app"

if [ "$zip" = 1 ]; then
  out="widget/build/MullvadRelayPicker-$version-macos.zip"
  rm -f "$out"
  ditto -c -k --keepParent "$app" "$out"
  echo "built: $(pwd)/$out"
fi
