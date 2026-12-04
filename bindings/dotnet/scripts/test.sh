#!/usr/bin/env bash
# All tests of the binding from source: builds the native library with Zig (zig on PATH or
# $ZIG) and runs the xUnit suite (ACVP vectors, round trips, misuse, concurrency, C cross-check).
#   bindings/dotnet/scripts/test.sh            # FASTSLHDSA_KAT=full runs every sigGen case
set -euo pipefail
here="$(cd "$(dirname "$0")/.." && pwd)"
exec dotnet test "$here/tests/FastSlhDsa.Tests" -c Release -nologo "$@"
