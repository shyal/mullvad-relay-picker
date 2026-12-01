#!/bin/sh
# Writes the version of Cargo.toml into the download commands of the README
# and of docs/install.md: the line `v=<version>`.
#
#   sh docs/version.sh          # write it
#   sh docs/version.sh --check  # fail if a file has another version (CI)
set -eu
cd "$(dirname "$0")/.."

version=$(sed -n 's/^version = "\(.*\)"$/\1/p' Cargo.toml | head -n 1)
[ -n "$version" ] || { echo "no version in Cargo.toml" >&2; exit 1; }

status=0
for f in README.md docs/install.md; do
    grep -q '^ *v=' "$f" || { echo "$f: no line v=<version>" >&2; exit 1; }
    new=$(sed "s/^\( *\)v=.*$/\1v=$version/" "$f")
    if [ "$new" != "$(cat "$f")" ]; then
        if [ "${1:-}" = --check ]; then
            echo "$f: the version is not $version. Run: sh docs/version.sh" >&2
            status=1
        else
            printf '%s\n' "$new" > "$f"
            echo "$f: v=$version"
        fi
    fi
done
exit $status
