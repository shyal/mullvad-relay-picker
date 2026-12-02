#!/bin/sh
# Prints which parts of the repository changed between two commits, one line
# <part>=true|false for each, in the format of $GITHUB_OUTPUT. The jobs of
# ci.yml run only for the parts they test.
#
#   sh .github/changes.sh <base> [<head>]
#
# With no base, or a base that is not in the clone (the first push of a
# branch, a run started by hand or on a schedule), every part has changed. A
# change to ci.yml or to this script changes every part too.
set -eu

parts="rust widget scripts version packages"
base=${1:-}
head=${2:-HEAD}

all() {
    for part in $parts; do echo "$part=true"; done
    exit 0
}

[ -n "$base" ] || all
git cat-file -e "$base^{commit}" 2>/dev/null || all

rust=false widget=false scripts=false version=false packages=false
for f in $(git diff --name-only "$base" "$head"); do
    case $f in
        .github/workflows/ci.yml | .github/changes.sh) all ;;
    esac
    # The program: cargo fmt, clippy, tests, build, coverage. The unit tests
    # read the files in tests/fixtures.
    case $f in
        src/* | tests/fixtures/* | Cargo.toml | Cargo.lock | clippy.toml | rustfmt.toml | .cargo/config*) rust=true ;;
    esac
    # The menu bar app, which also bundles the program.
    case $f in
        widget/*) widget=true ;;
    esac
    case $f in
        *.sh) scripts=true ;;
    esac
    # The version in the download commands (docs/version.sh --check).
    case $f in
        README.md | docs/install.md | docs/version.sh | Cargo.toml) version=true ;;
    esac
    # The packages that cargo audit checks.
    case $f in
        Cargo.lock | Cargo.toml | .cargo/audit.toml) packages=true ;;
    esac
done

echo "rust=$rust"
echo "widget=$widget"
echo "scripts=$scripts"
echo "version=$version"
echo "packages=$packages"
