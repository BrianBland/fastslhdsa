#!/usr/bin/env bash
# Release notes for <tag> from the commits since the previous v* tag.
#
#   .github/scripts/release-notes.sh <tag> <repository>   (repository: owner/name)
set -euo pipefail
[ "$#" = 2 ] || {
    echo "usage: release-notes.sh <tag> <owner/name>" >&2
    exit 1
}
tag="$1"
repository="$2"
version="${tag#v}"
if previous="$(git describe --tags --abbrev=0 --match 'v[0-9]*' "$tag^" 2>/dev/null)"; then
    range="$previous..$tag"
    heading="Changes since $previous"
else
    range="$tag"
    heading="Changes"
fi
echo "## $heading"
echo
git log --no-merges --format='- %s (%h)' "$range"
cat <<EOF

## Install

Every package installs from this repository at tag $tag; the lines for each language
are in [docs/RELEASING.md](https://github.com/$repository/blob/$tag/docs/RELEASING.md#install-from-github).
The C library for every target is attached below, with the header.

## Verify

    sha256sum --check --ignore-missing SHA256SUMS
    gh attestation verify fastslhdsa-$version-x86_64-linux-gnu.tar.gz --repo $repository \\
        --signer-workflow $repository/.github/workflows/release.yml
EOF
