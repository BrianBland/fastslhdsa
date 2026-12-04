#!/usr/bin/env bash
# Creates or completes the GitHub release <tag> with every file of <assets-dir>.
# Safe to re-run: a draft left by a failed run gets its assets replaced and is published;
# a published release is never changed, only compared with <assets-dir>/SHA256SUMS.
#
#   GH_TOKEN=... GH_REPO=owner/name .github/scripts/publish-release.sh <tag> <assets-dir> <notes-file>
set -euo pipefail

fail() {
    echo "publish-release: $*" >&2
    exit 1
}

[ "$#" = 3 ] || fail "usage: publish-release.sh <tag> <assets-dir> <notes-file>"
tag="$1"
assets="$2"
notes="$3"
[ -f "$assets/SHA256SUMS" ] || fail "$assets/SHA256SUMS missing"
mapfile -t files < <(find "$assets" -maxdepth 1 -type f | LC_ALL=C sort)

if draft="$(gh release view "$tag" --json isDraft --jq .isDraft 2>/dev/null)"; then
    if [ "$draft" = false ]; then
        published="$(mktemp -d)"
        gh release download "$tag" --pattern SHA256SUMS --dir "$published"
        cmp -s "$published/SHA256SUMS" "$assets/SHA256SUMS" ||
            fail "release $tag is already published with different assets; publish a new version instead"
        echo "publish-release: $tag already published with these assets"
        exit 0
    fi
    gh release upload "$tag" --clobber "${files[@]}"
    gh release edit "$tag" --notes-file "$notes"
else
    gh release create "$tag" --draft --verify-tag --title "fastslhdsa ${tag#v}" --notes-file "$notes" "${files[@]}"
fi
gh release edit "$tag" --draft=false --latest
echo "publish-release: published $tag with ${#files[@]} assets"
