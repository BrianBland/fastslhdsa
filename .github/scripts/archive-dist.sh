#!/usr/bin/env bash
# Packs zig build dist output into the release's per-target archives.
#
#   .github/scripts/archive-dist.sh <dist-dir> <version> <out-dir>
#
# Checks <dist-dir>/SHA256SUMS first, then writes, for every target directory,
# fastslhdsa-<version>-<target>.tar.gz (.zip for Windows) holding lib/, include/ and
# SHA256SUMS of its files, plus fastslhdsa-<version>-wasm32.wasm. Archives are
# reproducible: sorted names, fixed owner, and SOURCE_DATE_EPOCH (default: HEAD's commit
# time) as every mtime.
set -euo pipefail

fail() {
    echo "archive-dist: $*" >&2
    exit 1
}

[ "$#" = 3 ] || fail "usage: archive-dist.sh <dist-dir> <version> <out-dir>"
dist="$(cd "$1" && pwd)"
version="$2"
mkdir -p "$3"
out="$(cd "$3" && pwd)"
[[ "$version" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || fail "version $version is not MAJOR.MINOR.PATCH"
epoch="${SOURCE_DATE_EPOCH:-$(git log -1 --format=%ct)}"
export TZ=UTC

(cd "$dist" && sha256sum --check --strict --quiet SHA256SUMS) || fail "$dist/SHA256SUMS does not match the files"
listed_targets="$(cut -d' ' -f3 "$dist/SHA256SUMS" | cut -d/ -f1 | sort -u)"
present_targets="$(cd "$dist" && find . -mindepth 1 -maxdepth 1 -type d -printf '%f\n' | sort)"
[ "$listed_targets" = "$present_targets" ] || fail "target directories differ from SHA256SUMS"

staging="$(mktemp -d)"
trap 'rm -rf "$staging"' EXIT
for target in $present_targets; do
    name="fastslhdsa-$version-$target"
    cp -R "$dist/$target" "$staging/$name"
    sums="$(cd "$staging/$name" && find . -type f -printf '%P\n' | LC_ALL=C sort | xargs sha256sum)"
    printf '%s\n' "$sums" >"$staging/$name/SHA256SUMS"
    find "$staging/$name" -exec touch -h -d "@$epoch" {} +
    case "$target" in
    *-windows-*)
        rm -f "$out/$name.zip"
        (cd "$staging" && find "$name" -print | LC_ALL=C sort | zip -X -q -D "$out/$name.zip" -@)
        ;;
    *)
        tar --sort=name --mtime="@$epoch" --owner=0 --group=0 --numeric-owner --format=posix \
            --pax-option=exthdr.name=%d/PaxHeaders/%f,delete=atime,delete=ctime \
            -C "$staging" -cf - "$name" | gzip -n -9 >"$out/$name.tar.gz"
        ;;
    esac
done
wasm="$dist/wasm32-freestanding/lib/fastslhdsa.wasm"
[ -f "$wasm" ] || fail "missing $wasm"
cp "$wasm" "$out/fastslhdsa-$version-wasm32.wasm"
touch -d "@$epoch" "$out/fastslhdsa-$version-wasm32.wasm"
ls -1 "$out"
