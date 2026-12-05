#!/usr/bin/env bash
# Downloads a release tarball, checks it against a pinned sha256, unpacks it into
# <install-dir> and adds <install-dir> (or <install-dir>/<bin-subdir>) to GITHUB_PATH.
#
#   .github/scripts/install-tool.sh <url> <sha256> <install-dir> [bin-subdir]
set -euo pipefail

fail() {
    echo "install-tool: $*" >&2
    exit 1
}

[ "$#" = 3 ] || [ "$#" = 4 ] || fail "usage: install-tool.sh <url> <sha256> <install-dir> [bin-subdir]"
url="$1"
expected="$2"
install_dir="$3"
bin_dir="$install_dir/${4:-}"
[[ "$expected" =~ ^[0-9a-f]{64}$ ]] || fail "sha256 $expected is not 64 hex digits"
[[ "$url" == https://* ]] || fail "$url is not https"

mkdir -p "$install_dir"
download="$install_dir/download.tar.gz"
curl -fsSL --retry 2 -o "$download" "$url"
actual="$(sha256sum <"$download" | cut -d" " -f1)"
[ "$actual" = "$expected" ] || fail "$url has sha256 $actual, pinned $expected"
tar -xzf "$download" -C "$install_dir"
rm "$download"
[ -d "$bin_dir" ] || fail "$bin_dir missing after unpacking"
if [ -n "${GITHUB_PATH:-}" ]; then echo "$bin_dir" >>"$GITHUB_PATH"; fi
echo "$bin_dir"
