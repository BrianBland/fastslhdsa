#!/usr/bin/env bash
# .NET binding (bindings/dotnet/PACKAGING.md).
#
#   dotnet.sh test                    clone FASTSLHDSA_GIT_URL at FASTSLHDSA_GIT_REV, a new console
#                                     app with a project reference (building it runs Zig), the
#                                     quick start, then the whole suite incl. KATs
#   dotnet.sh package <dist> <out>    FastSlhDsa .nupkg and .snupkg with every platform's library,
#                                     restored from a local feed and tested
set -euo pipefail
cd "$(dirname "$0")/../../.."

case "${1:-}" in
test)
    bindings/dotnet/scripts/test-git-install.sh "$FASTSLHDSA_GIT_URL" "$FASTSLHDSA_GIT_REV"
    ;;
package)
    [ "$#" = 3 ] || exit 2
    dist="$(cd "$2" && pwd)"
    mkdir -p "$3"
    out="$(cd "$3" && pwd)"
    bindings/dotnet/scripts/pack.sh "$out" "$dist"
    bindings/dotnet/scripts/test-installed.sh "$out"
    ;;
*)
    echo "usage: dotnet.sh test | package <dist> <out>" >&2
    exit 2
    ;;
esac
