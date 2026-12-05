#!/usr/bin/env bash
# The documented install from git, in a clean directory: clone REPO_URL (default: this
# checkout), reference bindings/dotnet/src/FastSlhDsa from a new console app, run the
# README quick start, then run the test suite in the clone.
#   bindings/dotnet/scripts/test-git-install.sh [REPO_URL] [REV] [dotnet test arguments...]
set -euo pipefail
here="$(cd "$(dirname "$0")/.." && pwd)"
url="${1:-file://$(cd "$here/../.." && pwd)}"
rev="${2:-HEAD}"
shift $(( $# < 2 ? $# : 2 ))
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
export NUGET_PACKAGES="$work/packages"
cd "$work"
git clone --quiet "$url" fastslhdsa
git -C fastslhdsa checkout --quiet "$rev"
dotnet new console --name App --output App --framework net8.0 >/dev/null
dotnet add App reference fastslhdsa/bindings/dotnet/src/FastSlhDsa/FastSlhDsa.csproj >/dev/null
cat > App/Program.cs <<'EOF'
using FastSlhDsa;

using SecretKey key = Fips205.GenerateKey();                 // SLH-DSA-SHA2-128s
byte[] message = "hello"u8.ToArray();
Signature signature = Fips205.Sign(key, message);             // hedged
bool valid = Fips205.Verify(key.PublicKey, message, signature);
System.Console.WriteLine($"valid = {valid}");
return valid ? 0 : 1;
EOF
dotnet run --project App -c Release
dotnet test fastslhdsa/bindings/dotnet/tests/FastSlhDsa.Tests -c Release -nologo "$@"
