#!/usr/bin/env bash
# NOT SET UP (docs/RELEASING.md appendix). Pushes every tested gem (platform gems first, the
# all-platform gem last), skipping a version and platform RubyGems already has.
#   .github/scripts/publish/rubygems.sh <version> <gem-dir>   (credentials from the OIDC action)
set -euo pipefail
[ "$#" = 2 ] || { echo "usage: rubygems.sh <version> <gem-dir>" >&2; exit 2; }
version="$1"
published="$(curl -fsS https://rubygems.org/api/v1/versions/fastslhdsa.json 2>/dev/null || echo '[]')"
mapfile -t gems < <(find "$2" -maxdepth 1 -name "fastslhdsa-$version-*.gem" | LC_ALL=C sort)
gems+=("$2/fastslhdsa-$version.gem")
for gem in "${gems[@]}"; do
    platform="$(basename "$gem" .gem)"
    platform="${platform#"fastslhdsa-$version"}"
    platform="${platform#-}"
    platform="${platform:-ruby}"
    if printf '%s' "$published" | python3 -c 'import json,sys; v=json.load(sys.stdin); sys.exit(0 if any(e["number"]==sys.argv[1] and e["platform"]==sys.argv[2] for e in v) else 1)' "$version" "$platform"; then
        echo "rubygems: fastslhdsa $version $platform already published"
        continue
    fi
    gem push "$gem"
done
