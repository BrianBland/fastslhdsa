#!/usr/bin/env bash
# Node binding (bindings/node/PACKAGING.md).
#
#   node.sh test                    clone the repository, npm install in bindings/node (builds
#                                   with Zig), npm pack, tests and KATs on the installed tarball.
#                                   The binding's script clones with --branch, which takes no
#                                   commit, so this clones this checkout through a temporary
#                                   branch at FASTSLHDSA_GIT_REV.
#   node.sh package <dist> <out>    addons for the eight native targets (zig cc), one tarball
#                                   with every platform and the wasm module, installed and tested
set -euo pipefail
cd "$(dirname "$0")/../../.."

case "${1:-}" in
test)
    git branch --force fastslhdsa-install-test "$FASTSLHDSA_GIT_REV"
    node bindings/node/scripts/test-git-install.mjs "file://$(pwd)" fastslhdsa-install-test
    ;;
package)
    [ "$#" = 3 ] || exit 2
    addons="$(mktemp -d)"
    trap 'rm -rf "$addons"' EXIT
    mkdir -p "$3"
    node bindings/node/scripts/prebuild.mjs "$2" "$addons"
    node bindings/node/scripts/package.mjs "$2" "$addons" "$3"
    node bindings/node/scripts/test-installed.mjs "$3"/fastslhdsa-*.tgz vectors
    ;;
*)
    echo "usage: node.sh test | package <dist> <out>" >&2
    exit 2
    ;;
esac
