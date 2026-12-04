#!/usr/bin/env bash
# Ruby binding (bindings/ruby/PACKAGING.md).
#
#   ruby.sh test                    Bundler git: install at FASTSLHDSA_GIT_URL / FASTSLHDSA_GIT_REV
#                                   in a temporary project (needs zig on PATH); tests and KATs
#   ruby.sh package <dist> <out>    the platform gems and the all-platform gem into <out>,
#                                   then the gem of this machine installed and tested
set -euo pipefail
cd "$(dirname "$0")/../../.."

case "${1:-}" in
test)
    (cd bindings/ruby && ruby -S rake test_git REPO="$FASTSLHDSA_GIT_URL" REF="$FASTSLHDSA_GIT_REV")
    ;;
package)
    [ "$#" = 3 ] || exit 2
    dist="$(cd "$2" && pwd)"
    mkdir -p "$3"
    out="$(cd "$3" && pwd)"
    (cd bindings/ruby && ruby -S rake gems DIST="$dist" OUT="$out" && ruby -S rake test_installed GEMS="$out")
    ;;
*)
    echo "usage: ruby.sh test | package <dist> <out>" >&2
    exit 2
    ;;
esac
