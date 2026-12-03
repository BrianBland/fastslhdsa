#!/usr/bin/env bash
# Builds the independent C reference (slhdsa-c, pinned) and tools/ref/driver.c
# into output/ref. Only this script and the driver live in the repository.
#
#   tools/ref/build.sh            build (cached by upstream commit and sources)
#   tools/ref/build.sh --acvp     also check the reference against NIST ACVP
#                                 vectors for SLH-DSA-SHA2-128s
#   tools/ref/build.sh --acvp-all also check every ACVP parameter set (slow)
#
# Prints the driver path on success. FASTSLHDSA_REF_DIR overrides output/ref.
set -euo pipefail
repo="$(cd "$(dirname "$0")/../.." && pwd)"
out="${FASTSLHDSA_REF_DIR:-$repo/output/ref}"
upstream_url="https://github.com/slh-dsa/slhdsa-c"
upstream_commit="2b111e076a3bf0b6041651cf8746acf5ade56cc7"
acvp_url="https://raw.githubusercontent.com/usnistgov/ACVP-Server"
acvp_commit="a9496ad1031556369a9d2c1f20371ff2f50783c0"
cc="${CC:-cc}"
cflags=(-O2 -std=c99 -Wall -Wextra -Werror -Wno-unknown-pragmas)

acvp_mode=""
case "${1:-}" in
"") ;;
--acvp) acvp_mode="SLH-DSA-SHA2-128s" ;;
--acvp-all) acvp_mode="all" ;;
*)
    echo "usage: $0 [--acvp|--acvp-all]" >&2
    exit 2
    ;;
esac

source_dir="$out/slhdsa-c"
driver="$out/bin/slhdsa-ref"
mkdir -p "$out/bin"

if [ "$(git -C "$source_dir" rev-parse HEAD 2>/dev/null || true)" != "$upstream_commit" ]; then
    rm -rf "$source_dir"
    git clone --quiet "$upstream_url" "$source_dir"
    git -C "$source_dir" -c advice.detachedHead=false checkout --quiet "$upstream_commit"
fi
test "$(git -C "$source_dir" rev-parse HEAD)" = "$upstream_commit"
test -z "$(git -C "$source_dir" status --porcelain)"

stamp="$( (echo "$upstream_commit $cc ${cflags[*]}" && cat "$repo/tools/ref/driver.c") | sha256sum | cut -d' ' -f1)"
if [ ! -x "$driver" ] || [ "$(cat "$out/stamp" 2>/dev/null || true)" != "$stamp" ]; then
    temporary="$(mktemp "$out/bin/slhdsa-ref.XXXXXX")"
    "$cc" "${cflags[@]}" -I "$source_dir" "$source_dir"/*.c "$repo/tools/ref/driver.c" -o "$temporary"
    mv "$temporary" "$driver"
    echo "$stamp" >"$out/stamp"
fi

if [ -n "$acvp_mode" ]; then
    mkdir -p "$out/acvp"
    for kind in keyGen sigGen sigVer; do
        file="$out/acvp/$kind-$acvp_commit.json"
        if [ ! -s "$file" ]; then
            curl -sSfL -o "$file.tmp" "$acvp_url/$acvp_commit/gen-val/json-files/SLH-DSA-$kind-FIPS205/internalProjection.json"
            mv "$file.tmp" "$file"
        fi
    done
    python3 -I "$repo/tools/ref/acvp.py" --driver "$driver" --parameter-set "$acvp_mode" \
        "$out/acvp/keyGen-$acvp_commit.json" "$out/acvp/sigGen-$acvp_commit.json" "$out/acvp/sigVer-$acvp_commit.json" >&2
fi
echo "$driver"
