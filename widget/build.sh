#!/bin/sh
# Builds the menu bar app into widget/build/RelayBar.app.
# It does not install the app and does not start it.
set -eu
cd "$(dirname "$0")"
app=build/RelayBar.app
rm -rf "$app"
mkdir -p "$app/Contents/MacOS"
swiftc -O -o "$app/Contents/MacOS/RelayBar" RelayBar.swift
cp Info.plist "$app/Contents/Info.plist"
echo "built: $(pwd)/$app"
