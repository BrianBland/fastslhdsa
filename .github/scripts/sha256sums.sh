#!/usr/bin/env bash
# Writes <dir>/SHA256SUMS over every regular file of <dir> except itself, sorted by name.
#
#   .github/scripts/sha256sums.sh <dir>
set -euo pipefail
[ "$#" = 1 ] || {
    echo "usage: sha256sums.sh <dir>" >&2
    exit 1
}
cd "$1"
sums="$(find . -maxdepth 1 -type f ! -name SHA256SUMS ! -name '*.sigstore.json' -printf '%P\n' | LC_ALL=C sort | xargs sha256sum)"
printf '%s\n' "$sums" >SHA256SUMS
cat SHA256SUMS
