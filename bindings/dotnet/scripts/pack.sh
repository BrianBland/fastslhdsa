#!/usr/bin/env bash
# Builds the FastSlhDsa .nupkg and .snupkg into OUT_DIR.
#   bindings/dotnet/scripts/pack.sh OUT_DIR DIST_DIR   every platform from a tree laid out like
#                                                      zig-out/dist/<target>/lib (no Zig needed)
#   bindings/dotnet/scripts/pack.sh OUT_DIR            this machine only, built with Zig
set -euo pipefail
here="$(cd "$(dirname "$0")/.." && pwd)"
if [ $# -lt 1 ] || [ $# -gt 2 ]; then
  echo "usage: $0 OUT_DIR [DIST_DIR]" >&2
  exit 2
fi
out="$(mkdir -p "$1" && cd "$1" && pwd)"
native=()
if [ $# -eq 2 ]; then
  native=("-p:FastSlhDsaNativeDir=$(cd "$2" && pwd)")
fi
dotnet pack "$here/src/FastSlhDsa" -c Release -nologo -o "$out" -p:ContinuousIntegrationBuild=true "${native[@]}"
ls -l "$out"/FastSlhDsa.*nupkg
