#!/usr/bin/env bash
# Installs the Zig that build.zig.zon pins (minimum_zig_version) for this machine's OS and CPU
# and checks its sha256 against the pins below. With --minisign it also checks the Zig
# Software Foundation signature (needs minisign on PATH).
#
#   .github/scripts/install-zig.sh [--minisign] [install-root]
#
# Prints the directory holding the zig binary; on GitHub Actions also adds it to GITHUB_PATH.
# The pins come from https://ziglang.org/download/index.json; each tarball's signature was
# checked with minisign against the key below before it was pinned.
set -euo pipefail

zig_minisign_key="RWSGOq2NVecA2UPNdBUZykf1CCb147pkmdtYxgb3Ti+JO/wCYvhbAb/U"

pinned_sha256() {
    case "$1" in
    0.17.1-x86_64-linux) echo 3581863e3cbcfd0fce0efc682ce7e9e93da96668a977791d356a26d2a7e9b17a ;;
    0.17.1-aarch64-linux) echo a1546d5646eb184437918d6635ca6b762a0e889eac09cef720ee7a1ed3fe7795 ;;
    0.17.1-x86_64-macos) echo 9af07b20319fbd0c92ee46ad23e81d6a782b1aaea2cfb8dcbff35f1d2c7ddbb7 ;;
    0.17.1-aarch64-macos) echo 75f1bc7a1e9852f17ec9a0c1895f767c4ec56d46bc8a834920eece1d0359dd8d ;;
    0.17.1-x86_64-windows) echo b03f477a1943673e02aca0f570e8030dffd536ce1f45cbc4d3326ec31159562e ;;
    0.17.1-aarch64-windows) echo 4789895bdb1e312a2ea73b2a7c0a0cc8d2ab62ba6976e834a7c54cf443377c15 ;;
    *) return 1 ;;
    esac
}

# Mirrors first (the Zig project asks CI not to download from ziglang.org), the origin last.
# Every download is checked against the pinned sha256, so a source only affects availability.
sources=(
    "https://pkg.hexops.org/zig"
    "https://zigmirror.hryx.net/zig"
    "https://zig.linus.dev/zig"
    "https://ziglang.org/download/VERSION"
)

fail() {
    echo "install-zig: $*" >&2
    exit 1
}

check_minisign=0
if [ "${1:-}" = "--minisign" ]; then
    check_minisign=1
    shift
fi
root="$(cd "$(dirname "$0")/../.." && pwd)"
install_root="${1:-${RUNNER_TEMP:-$HOME/.cache}/fastslhdsa-zig}"

version="$(sed -n 's/^    \.minimum_zig_version = "\([0-9.]*\)",$/\1/p' "$root/build.zig.zon")"
[ -n "$version" ] || fail "no minimum_zig_version in build.zig.zon"

case "$(uname -s)" in
Linux) os=linux ;;
Darwin) os=macos ;;
MINGW* | MSYS* | CYGWIN*) os=windows ;;
*) fail "unsupported OS $(uname -s)" ;;
esac
# RUNNER_ARCH names the runner's CPU even where the shell itself runs emulated (x64 Git
# Bash on Windows on Arm); outside GitHub Actions the machine name is the CPU.
machine="${RUNNER_ARCH:-$(uname -m)}"
case "$machine" in
X64 | x86_64 | amd64) arch=x86_64 ;;
ARM64 | aarch64 | arm64) arch=aarch64 ;;
*) fail "unsupported CPU $machine" ;;
esac

if [ "$os" = windows ]; then install_root="$(cygpath -u "$install_root")"; fi

platform="$arch-$os"
expected="$(pinned_sha256 "$version-$platform")" || fail "no sha256 pinned for zig $version on $platform"
extension=tar.xz
if [ "$os" = windows ]; then extension=zip; fi
name="zig-$platform-$version"
file="$name.$extension"

# Hashes stdin, never a named file: GNU sha256sum escapes a file name holding a backslash
# (RUNNER_TEMP is D:\a\_temp on Windows) by prefixing its output line with "\".
sha256_of() {
    if command -v sha256sum >/dev/null; then
        sha256sum <"$1" | cut -d' ' -f1
    else
        shasum -a 256 <"$1" | cut -d' ' -f1
    fi
}

mkdir -p "$install_root"
download="$install_root/$file"
if [ ! -f "$download" ] || [ "$(sha256_of "$download")" != "$expected" ]; then
    rm -f "$download"
    for source in "${sources[@]}"; do
        url="${source/VERSION/$version}/$file"
        if curl -fsSL --retry 2 --connect-timeout 15 -o "$download.part" "$url?source=github-fastslhdsa" &&
            [ "$(sha256_of "$download.part")" = "$expected" ]; then
            mv "$download.part" "$download"
            break
        fi
        echo "install-zig: $url failed or did not match the pinned sha256" >&2
        rm -f "$download.part"
    done
fi
[ -f "$download" ] || fail "no source served $file with sha256 $expected"
[ "$(sha256_of "$download")" = "$expected" ] || fail "$file sha256 differs from the pin"

if [ "$check_minisign" = 1 ]; then
    curl -fsSL --retry 2 -o "$download.minisig" "https://ziglang.org/download/$version/$file.minisig"
    minisign -Vm "$download" -x "$download.minisig" -P "$zig_minisign_key" >&2
fi

rm -rf "${install_root:?}/$name"
if [ "$os" = windows ]; then
    pwsh -NoProfile -Command "Expand-Archive -LiteralPath '$(cygpath -w "$download")' -DestinationPath '$(cygpath -w "$install_root")'"
else
    tar -xJf "$download" -C "$install_root"
fi
zig_directory="$install_root/$name"
[ "$("$zig_directory/zig" version)" = "$version" ] || fail "installed zig does not report $version"
if [ -n "${GITHUB_PATH:-}" ]; then
    if [ "$os" = windows ]; then cygpath -w "$zig_directory" >>"$GITHUB_PATH"; else echo "$zig_directory" >>"$GITHUB_PATH"; fi
fi
echo "$zig_directory"
