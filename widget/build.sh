#!/bin/sh
# Builds the app into widget/build/MullvadRelayPicker.app: the menu bar item with the
# mullvad-relay-picker program in it. Then it quits every MullvadRelayPicker that
# runs, puts the new app in /Applications in place of the old one, and opens it,
# so that an old app can't run again. With CI set (as on GitHub Actions) it never
# installs: a self-hosted runner can share the Mac with the app in use.
#
#   sh widget/build.sh              for this computer
#   sh widget/build.sh --no-install build only, in widget/build
#   sh widget/build.sh --universal  for Apple silicon and Intel in one app
#   sh widget/build.sh --zip        also widget/build/MullvadRelayPicker-<version>-macos.zip
#   sh widget/build.sh --icon       draw widget/MullvadRelayPicker.icns again, and stop
#   sh widget/build.sh --notarize   send the signed app to Apple, and staple the ticket
#                                   to it (before --zip). Needs SIGN_IDENTITY and
#                                   NOTARY_KEY, NOTARY_KEY_ID, NOTARY_ISSUER (below)
#   sh widget/build.sh --prebuilt   run no cargo: take the programs that an earlier
#                                   `cargo build --release --locked` (with --target
#                                   aarch64-apple-darwin and x86_64-apple-darwin for
#                                   --universal) left in target/, with
#                                   MACOSX_DEPLOYMENT_TARGET=13.0 as below. It does
#                                   not check that they are of the current source
#                                   or Cargo.toml version: build them right before
#                                   (as the Release workflow does)
#
# With no SIGN_IDENTITY, the app is signed with no identity ("ad hoc") and is not
# notarized. SIGN_IDENTITY is a Developer ID Application identity in a keychain,
# for example "Developer ID Application: Name (TEAMID)", or the SHA-1 hash of its
# certificate (`security find-identity -v -p codesigning`): the app is then signed
# with it, with the hardened runtime and a secure timestamp, as notarization needs.
# NOTARY_KEY is the path of an App Store Connect API key (.p8), NOTARY_KEY_ID its
# key ID and NOTARY_ISSUER its issuer ID.
set -eu
cd "$(dirname "$0")/.."

universal=0 zip=0 notarize=0 prebuilt=0 install=1
[ -z "${CI:-}" ] || install=0
for arg in "$@"; do
  case "$arg" in
    --no-install) install=0 ;;
    --universal) universal=1 ;;
    --zip) zip=1 ;;
    --notarize) notarize=1 ;;
    --prebuilt) prebuilt=1 ;;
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
# The app asks before setup adds a device when setup exits with ASK_FIRST
# (src/install.rs), which the app has as askFirst: the two must be the same number.
# All of src/ is read, so the check still finds the constant if it moves to
# another file.
rust_code=$(find src -name '*.rs' -exec cat {} + | sed -n 's/^const ASK_FIRST: i32 = \([0-9][0-9]*\);$/\1/p')
swift_code=$(sed -n 's/^let askFirst: Int32 = \([0-9][0-9]*\)$/\1/p' widget/MullvadRelayPicker.swift)
if [ -z "$rust_code" ] || [ "$rust_code" != "$swift_code" ]; then
  echo "ASK_FIRST in src/ is \"$rust_code\" and askFirst in widget/MullvadRelayPicker.swift is \"$swift_code\": they must be the same number" >&2
  exit 1
fi

# The same for the folder of the hardened install: HARDENED_DIR in src/ and
# hardenedFolder in the app.
rust_dir=$(find src -name '*.rs' -exec cat {} + | sed -n 's/^const HARDENED_DIR: &str = "\(.*\)";$/\1/p')
swift_dir=$(sed -n 's/^let hardenedFolder = "\(.*\)"$/\1/p' widget/MullvadRelayPicker.swift)
if [ -z "$rust_dir" ] || [ "$rust_dir" != "$swift_dir" ]; then
  echo "HARDENED_DIR in src/ is \"$rust_dir\" and hardenedFolder in widget/MullvadRelayPicker.swift is \"$swift_dir\": they must be the same" >&2
  exit 1
fi

identity=${SIGN_IDENTITY:--}
if [ "$notarize" = 1 ]; then
  [ "$identity" != - ] || { echo "--notarize needs SIGN_IDENTITY: Apple notarizes only a Developer ID signature" >&2; exit 2; }
  for name in NOTARY_KEY NOTARY_KEY_ID NOTARY_ISSUER; do
    eval "value=\${$name:-}"
    [ -n "$value" ] || { echo "--notarize needs $name" >&2; exit 2; }
  done
fi

# The oldest macOS that the app starts on. "Start at login" needs 13.
export MACOSX_DEPLOYMENT_TARGET=13.0
version=$(sed -n 's/^version = "\(.*\)"/\1/p' Cargo.toml | head -1)
app=widget/build/MullvadRelayPicker.app
bin="$app/Contents/MacOS"
rm -rf "$app"
mkdir -p "$bin" "$app/Contents/Resources"

if [ "$universal" = 1 ]; then
  if [ "$prebuilt" = 0 ]; then
    for arch in aarch64 x86_64; do
      cargo build --release --locked --target "$arch-apple-darwin"
    done
  fi
  lipo -create -output "$bin/mullvad-relay-picker" \
    target/aarch64-apple-darwin/release/mullvad-relay-picker \
    target/x86_64-apple-darwin/release/mullvad-relay-picker
  for arch in arm64 x86_64; do
    swiftc -O -target "$arch-apple-macos$MACOSX_DEPLOYMENT_TARGET" -o "widget/build/MullvadRelayPicker-$arch" widget/MullvadRelayPicker.swift
  done
  lipo -create -output "$bin/MullvadRelayPicker" widget/build/MullvadRelayPicker-arm64 widget/build/MullvadRelayPicker-x86_64
  rm widget/build/MullvadRelayPicker-arm64 widget/build/MullvadRelayPicker-x86_64
else
  [ "$prebuilt" = 1 ] || cargo build --release --locked
  cp target/release/mullvad-relay-picker "$bin/mullvad-relay-picker"
  swiftc -O -target "$(uname -m)-apple-macos$MACOSX_DEPLOYMENT_TARGET" -o "$bin/MullvadRelayPicker" widget/MullvadRelayPicker.swift
fi

cp widget/Info.plist "$app/Contents/Info.plist"
plutil -replace CFBundleShortVersionString -string "$version" "$app/Contents/Info.plist"
plutil -replace CFBundleVersion -string "$version" "$app/Contents/Info.plist"
cp widget/MullvadRelayPicker.icns "$app/Contents/Resources/MullvadRelayPicker.icns"
if [ "$identity" = - ]; then
  codesign --force --sign - "$bin/mullvad-relay-picker"
  codesign --force --sign - "$app"
else
  # The program inside first, then the app, which seals it.
  codesign --force --options runtime --timestamp --sign "$identity" "$bin/mullvad-relay-picker"
  codesign --force --options runtime --timestamp --sign "$identity" "$app"
fi
echo "built: $(pwd)/$app"

if [ "$notarize" = 1 ]; then
  # Apple takes a zip of the app. The ticket then goes on the app itself, so that
  # macOS can check it with no network; the zip below is made after that.
  work=$(mktemp -d)
  ditto -c -k --keepParent "$app" "$work/notarize.zip"
  # Its exit status is not what tells a rejected app, so it does not stop the
  # script: the status in its output does. An error (no network, a bad key)
  # leaves no status, and then the script stops.
  xcrun notarytool submit "$work/notarize.zip" --key "$NOTARY_KEY" --key-id "$NOTARY_KEY_ID" \
    --issuer "$NOTARY_ISSUER" --wait --timeout 1h --output-format json > "$work/result.json" || true
  status=$(plutil -extract status raw -o - "$work/result.json" 2>/dev/null) || {
    echo "notarization: notarytool gave no status (see its error above):" >&2
    cat "$work/result.json" >&2
    exit 1
  }
  if [ "$status" != Accepted ]; then
    echo "notarization: $status. Apple's log:" >&2
    xcrun notarytool log "$(plutil -extract id raw -o - "$work/result.json")" --key "$NOTARY_KEY" \
      --key-id "$NOTARY_KEY_ID" --issuer "$NOTARY_ISSUER" >&2 || true
    exit 1
  fi
  rm -rf "$work"
  # Right after Accepted, the ticket is sometimes not yet on Apple's servers
  # for stapler: try 3 times, 20 s apart.
  tries=0
  until xcrun stapler staple "$app"; do
    tries=$((tries + 1))
    [ "$tries" -lt 3 ] || { echo "notarization: stapler could not staple the ticket" >&2; exit 1; }
    sleep 20
  done
  xcrun stapler validate "$app"
  echo "notarized: $(pwd)/$app"
fi

if [ "$zip" = 1 ]; then
  out="widget/build/MullvadRelayPicker-$version-macos.zip"
  rm -f "$out"
  ditto -c -k --keepParent "$app" "$out"
  echo "built: $(pwd)/$out"
fi

if [ "$install" = 1 ]; then
  target=/Applications/MullvadRelayPicker.app
  me=$(id -u)
  # A quit reaches one app of the bundle ID, so it goes out until none is left,
  # the one in widget/build too. An app that runs an uninstall refuses to quit:
  # the script then stops and leaves the old app where it is.
  tries=0
  while pgrep -U "$me" -x MullvadRelayPicker >/dev/null; do
    [ "$tries" -lt 20 ] || {
      echo "MullvadRelayPicker did not quit (an uninstall may be running in it), so $target is still the old app" >&2
      exit 1
    }
    osascript -e 'with timeout of 5 seconds' -e 'quit app id "io.github.shyal.MullvadRelayPicker"' \
      -e 'end timeout' >/dev/null 2>&1 || true
    tries=$((tries + 1))
    sleep 0.5
  done
  # Its test job ends a moment after the app, and frees the port of the
  # history page for the new one.
  tries=0
  while pgrep -U "$me" -f 'MacOS/mullvad-relay-picker run --with-parent' >/dev/null && [ "$tries" -lt 20 ]; do
    tries=$((tries + 1))
    sleep 0.5
  done
  rm -rf "$target"
  ditto "$app" "$target"
  # After a hardened install, the app runs only a copy there that is the same
  # as its own program (see docs/setup.md).
  hardened="$rust_dir/mullvad-relay-picker"
  if [ -e "$hardened" ] && ! cmp -s "$hardened" "$target/Contents/MacOS/mullvad-relay-picker"; then
    echo "The app won't start its tests until you copy its program to $rust_dir:" >&2
    echo "  sudo install -o root -g wheel -m 755 $target/Contents/MacOS/mullvad-relay-picker '$rust_dir/'" >&2
  fi
  open "$target"
  echo "installed: $target"
fi
