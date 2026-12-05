#!/usr/bin/env bash
# Runs the whole test suite against an installed FastSlhDsa package instead of the source:
# a temporary copy of the tests restores FastSlhDsa from PACKAGE_DIR (the .nupkg built by
# pack.sh) into an empty package cache.
#   bindings/dotnet/scripts/test-installed.sh PACKAGE_DIR
set -euo pipefail
here="$(cd "$(dirname "$0")/.." && pwd)"
repo="$(cd "$here/../.." && pwd)"
if [ $# -ne 1 ]; then
  echo "usage: $0 PACKAGE_DIR" >&2
  exit 2
fi
packages="$(cd "$1" && pwd)"
shift
version="$(sed -n 's|^    <Version>\(.*\)</Version>$|\1|p' "$here/Directory.Build.props")"
test -f "$packages/FastSlhDsa.$version.nupkg" || { echo "no FastSlhDsa.$version.nupkg in $packages" >&2; exit 1; }
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
mkdir -p "$work/tests"
cp "$here/Directory.Build.props" "$work/"
cp "$here"/tests/FastSlhDsa.Tests/*.cs "$here"/tests/FastSlhDsa.Tests/*.csproj "$work/tests/"
cat > "$work/nuget.config" <<EOF
<?xml version="1.0" encoding="utf-8"?>
<configuration>
  <packageSources>
    <clear />
    <add key="local" value="$packages" />
    <add key="nuget.org" value="https://api.nuget.org/v3/index.json" />
  </packageSources>
  <packageSourceMapping>
    <packageSource key="local"><package pattern="FastSlhDsa" /></packageSource>
    <packageSource key="nuget.org"><package pattern="*" /></packageSource>
  </packageSourceMapping>
</configuration>
EOF
export NUGET_PACKAGES="$work/packages"
export FASTSLHDSA_VECTORS_DIR="$repo/vectors"
cd "$work"
dotnet test tests -c Release -nologo -p:FastSlhDsaPackageVersion="$version" "$@"
