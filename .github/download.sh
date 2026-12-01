#!/bin/sh
# Download one file of a GitHub release and check its SHA-256.
#
#   .github/download.sh OWNER/REPO TAG FILE SHA256 OUT
#
# A file that is already at OUT with the right SHA-256 (from the cache of the
# job) is kept. Else the file comes through the GitHub API, with the token of
# the job in GH_TOKEN, and is tried 5 times: the release CDN can answer a CI
# machine with an error (HTTP 618, 5xx), and one error must not fail the job.
# A file with a different SHA-256 fails at once: that is not a network error.
set -eu

repo=$1 tag=$2 file=$3 sha256=$4 out=$5

valid() {
	echo "$sha256  $out" | sha256sum --check --status
}

if [ -f "$out" ] && valid; then
	echo "$file: from the cache"
	exit 0
fi

mkdir -p "$(dirname "$out")"
delay=5
attempt=1
while :; do
	rm -f "$out"
	if gh release download "$tag" --repo "$repo" --pattern "$file" --output "$out"; then
		if valid; then
			echo "$file: downloaded"
			exit 0
		fi
		echo "$file: the SHA-256 is not $sha256" >&2
		sha256sum "$out" >&2
		exit 1
	fi
	if [ "$attempt" -ge 5 ]; then
		echo "$file: no download after $attempt attempts" >&2
		exit 1
	fi
	echo "$file: attempt $attempt failed, next in $delay s" >&2
	sleep "$delay"
	attempt=$((attempt + 1))
	delay=$((delay * 2))
done
