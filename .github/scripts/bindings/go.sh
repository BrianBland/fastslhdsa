#!/usr/bin/env bash
# Go binding (bindings/go/PACKAGING.md). Go runs no build step at install time, so the module
# carries prebuilt static libraries at its release tag bindings/go/vX.Y.Z.
#
#   go.sh test <dist>               a clone of this checkout with the libraries of <dist>
#                                   committed under the release tag, go get through git exactly
#                                   as from GitHub into a clean GOPATH; tests, KATs, go vet, the
#                                   example and a vendored build
#   go.sh package <dist> <out>      nothing: the Go release is a tag (go.sh tag)
#   go.sh tag <dist> <version>      on a detached child of HEAD: the libraries of <dist> committed,
#                                   tagged bindings/go/v<version>; prints the tag commit
set -euo pipefail
cd "$(dirname "$0")/../../.."
root="$(pwd)"

case "${1:-}" in
test)
    [ "$#" = 2 ] || exit 2
    dist="$(cd "$2" && pwd)"
    (cd bindings/go && go run installtest.go -dist "$dist" -repo "$root")
    ;;
package)
    [ "$#" = 3 ] || exit 2
    ;;
tag)
    [ "$#" = 3 ] || exit 2
    dist="$(cd "$2" && pwd)"
    tag="bindings/go/v$3"
    [ "$(sed -n 's/^const Version = "\(.*\)"$/\1/p' bindings/go/version.go)" = "$3" ] ||
        { echo "go.sh: bindings/go/version.go is not $3" >&2; exit 1; }
    git checkout --quiet --detach HEAD
    (cd bindings/go && go run native.go package -dist "$dist" -out .)
    git add -f bindings/go/libfastslhdsa_*.a bindings/go/fastslhdsa.h
    git -c user.name="github-actions[bot]" -c user.email="41898282+github-actions[bot]@users.noreply.github.com" \
        commit --quiet -m "release: Go module v$3 native libraries"
    git tag "$tag"
    git rev-parse "$tag^{commit}"
    ;;
*)
    echo "usage: go.sh test <dist> | package <dist> <out> | tag <dist> <version>" >&2
    exit 2
    ;;
esac
