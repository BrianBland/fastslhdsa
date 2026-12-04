#!/usr/bin/env bash
# NOT SET UP (docs/RELEASING.md appendix). Publishes fastslhdsa-sys, then fastslhdsa (cargo
# waits until the index has the first), skipping a crate version crates.io already has.
# Run after bindings/rust/scripts/package.sh filled fastslhdsa-sys/prebuilt and zig/.
#   CARGO_REGISTRY_TOKEN=... .github/scripts/publish/crates.sh <version>
set -euo pipefail
[ "$#" = 1 ] || { echo "usage: crates.sh <version>" >&2; exit 2; }
cd "$(dirname "$0")/../../../bindings/rust"
for crate in fastslhdsa-sys fastslhdsa; do
    if curl -fsS -o /dev/null -A "fastslhdsa-release (github.com/gakonst/fastslhdsa)" \
        "https://crates.io/api/v1/crates/$crate/$1"; then
        echo "crates.io: $crate $1 already published"
        continue
    fi
    cargo publish -p "$crate" --allow-dirty --no-verify
done
