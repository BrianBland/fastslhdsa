#!/usr/bin/env bash
# Secondary path, for a crates.io release (not used today): packs both crates
# as .crate files with the prebuilt static libraries of every supported
# target and the Zig sources (for the build-from-source feature) inside.
# Does not run Zig.
#
#   bindings/rust/scripts/package.sh DIST_DIR OUT_DIR
#
# DIST_DIR is laid out like zig-out/dist/<target>/{lib,include}.
set -euo pipefail

dist=$(cd "${1:?usage: package.sh DIST_DIR OUT_DIR}" && pwd)
out=${2:?usage: package.sh DIST_DIR OUT_DIR}
mkdir -p "$out"
out=$(cd "$out" && pwd)
here=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
root=$(cd "$here/../.." && pwd)
sys="$here/fastslhdsa-sys"
targets=(x86_64-linux-gnu x86_64-linux-musl aarch64-linux-gnu aarch64-linux-musl x86_64-macos aarch64-macos x86_64-windows-gnu aarch64-windows-gnu)

rm -rf "$sys/prebuilt" "$sys/zig"
for target in "${targets[@]}"; do
  library=""
  # Windows: fastslhdsa_static.lib (fastslhdsa.lib there is the DLL import library).
  for name in libfastslhdsa.a fastslhdsa_static.lib; do
    [[ -f "$dist/$target/lib/$name" ]] && library="$dist/$target/lib/$name"
  done
  [[ -n "$library" ]] || { echo "package.sh: no static library in $dist/$target/lib" >&2; exit 1; }
  mkdir -p "$sys/prebuilt/$target"
  cp "$library" "$sys/prebuilt/$target/"
done
mkdir -p "$sys/zig"
cp -R "$root/build.zig" "$root/build.zig.zon" "$root/src" "$root/include" "$root/tools" "$sys/zig/"

export PYRAMID_CARGO_LOGGED=1
cd "$here"
cargo package --workspace --exclude fastslhdsa-bench --no-verify --allow-dirty
mkdir -p "$out"
cp target/package/fastslhdsa-sys-*.crate target/package/fastslhdsa-[0-9]*.crate "$out/"
ls -l "$out"
