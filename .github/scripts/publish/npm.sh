#!/usr/bin/env bash
# NOT SET UP (docs/RELEASING.md appendix). Publishes the tested npm tarball with trusted
# publishing (OIDC; provenance is automatic) unless the version is already on npm.
#   .github/scripts/publish/npm.sh <version> <tarball>
set -euo pipefail
[ "$#" = 2 ] || { echo "usage: npm.sh <version> <tarball>" >&2; exit 2; }
if [ "$(npm view "fastslhdsa@$1" version 2>/dev/null)" = "$1" ]; then
    echo "npm: fastslhdsa@$1 already published"
    exit 0
fi
npm publish "$2" --access public
