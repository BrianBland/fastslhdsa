#!/usr/bin/env bash
# Publishes the Go module of a release: a commit with the prebuilt static libraries of
# <dist> on a detached child of the release commit, tagged bindings/go/v<version>; only the
# tag is pushed, master never gets the libraries. Safe to re-run: a tag already on GitHub is
# left alone (the Go checksum database records a tag's contents for good).
#
#   GH_TOKEN=... .github/scripts/go-module-tag.sh <dist> <version>
set -euo pipefail
cd "$(dirname "$0")/../.."

[ "$#" = 2 ] || {
    echo "usage: go-module-tag.sh <dist> <version>" >&2
    exit 2
}
dist="$1"
version="$2"
tag="bindings/go/v$version"
remote="https://github.com/$GITHUB_REPOSITORY"
if git ls-remote --exit-code --tags "$remote" "refs/tags/$tag" >/dev/null; then
    echo "go-module-tag: $tag already on GitHub; leaving it"
    exit 0
fi
commit="$(.github/scripts/bindings/go.sh tag "$dist" "$version" | tail -n 1)"
echo "go-module-tag: $tag -> $commit (child of $GITHUB_SHA)"
[ "$(git rev-parse "$commit^")" = "$GITHUB_SHA" ] || { echo "go-module-tag: $commit is not a child of $GITHUB_SHA" >&2; exit 1; }
authorization="$(printf 'x-access-token:%s' "$GH_TOKEN" | base64 -w0)"
git -c "http.$remote/.extraheader=AUTHORIZATION: basic $authorization" push "$remote" "refs/tags/$tag:refs/tags/$tag"
GOPROXY=https://proxy.golang.org go list -m "github.com/gakonst/fastslhdsa/bindings/go@v$version" ||
    echo "go-module-tag: the proxy has not fetched v$version yet; the first go get will"
