#!/usr/bin/env bash
# Rust binding (bindings/rust/PACKAGING.md).
#
#   rust.sh test                    both crates as git dependencies at FASTSLHDSA_GIT_URL /
#                                   FASTSLHDSA_GIT_REV in a fresh project and CARGO_HOME (build.rs
#                                   runs Zig); tests, KATs and the example against them
#   rust.sh package <dist> <out>    fastslhdsa-sys and fastslhdsa .crate files with the prebuilt
#                                   static libraries
set -euo pipefail
cd "$(dirname "$0")/../../.."

case "${1:-}" in
test)
    bindings/rust/scripts/test-git-install.sh "$FASTSLHDSA_GIT_URL" "$FASTSLHDSA_GIT_REV"
    ;;
package)
    [ "$#" = 3 ] || exit 2
    bindings/rust/scripts/package.sh "$2" "$3"
    ;;
*)
    echo "usage: rust.sh test | package <dist> <out>" >&2
    exit 2
    ;;
esac
