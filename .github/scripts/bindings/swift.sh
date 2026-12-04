#!/usr/bin/env bash
# Swift binding (bindings/swift/PACKAGING.md; Package.swift at the repository root).
#
#   swift.sh test                    a fresh consumer package depending on FASTSLHDSA_GIT_URL at
#                                    revision FASTSLHDSA_GIT_REV, build-native from the resolved
#                                    checkout (Zig), release build, the ACVP check against it
#   swift.sh package <dist> <out>    FastSLHDSANative.xcframework.zip for Apple platforms
#                                    (deterministic, assembled without Xcode) and its checked
#                                    layout. When Package.swift names a binary target, its
#                                    checksum must equal this zip's and its url the release asset.
set -euo pipefail
cd "$(dirname "$0")/../../.."

case "${1:-}" in
test)
    bindings/swift/scripts/test-installed --repo "$FASTSLHDSA_GIT_URL" --revision "$FASTSLHDSA_GIT_REV"
    ;;
package)
    [ "$#" = 3 ] || exit 2
    work="$(mktemp -d)"
    trap 'rm -rf "$work"' EXIT
    version="$(scripts/set-version --print)"
    output="$(python3 -I bindings/swift/scripts/xcframework.py assemble --dist "$2" --out "$work")"
    printf '%s\n' "$output"
    python3 -I bindings/swift/scripts/xcframework.py check "$work/FastSLHDSANative.xcframework"
    checksum="$(printf '%s\n' "$output" | sed -n 's/^checksum \([0-9a-f]\{64\}\)$/\1/p')"
    [ -n "$checksum" ] || { echo "swift.sh: no checksum printed" >&2; exit 1; }
    asset="fastslhdsa-$version-FastSLHDSANative.xcframework.zip"
    mkdir -p "$3"
    cp "$work/FastSLHDSANative.xcframework.zip" "$3/$asset"
    url="$(sed -n 's/^let xcframeworkURL = "\(.*\)"$/\1/p' Package.swift)"
    pinned="$(sed -n 's/^let xcframeworkChecksum = "\(.*\)"$/\1/p' Package.swift)"
    if [ -z "$url$pinned" ]; then
        echo "swift.sh: Package.swift names no binary target; Apple platforms build from source"
    else
        [ "$url" = "https://github.com/gakonst/fastslhdsa/releases/download/v$version/$asset" ] ||
            { echo "swift.sh: Package.swift xcframeworkURL is $url, not this release's asset" >&2; exit 1; }
        [ "$pinned" = "$checksum" ] ||
            { echo "swift.sh: Package.swift checksum $pinned, this build's zip $checksum" >&2; exit 1; }
    fi
    ;;
*)
    echo "usage: swift.sh test | package <dist> <out>" >&2
    exit 2
    ;;
esac
