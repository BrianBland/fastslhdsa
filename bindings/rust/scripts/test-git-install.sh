#!/usr/bin/env bash
# Installs the crates the way users do, as a git dependency on the repository,
# into a fresh temporary project with a fresh CARGO_HOME, then runs this
# binding's tests and example against that installed copy (not this tree).
#
#   bindings/rust/scripts/test-git-install.sh [REPO_URL] [REV]
#
# REPO_URL defaults to https://github.com/gakonst/fastslhdsa; a local clone
# works as file:///path/to/clone. REV is a commit, tag or branch (default:
# the default branch). Needs cargo and Zig 0.17.1 (zig on PATH or FASTSLHDSA_ZIG),
# and network access for crates.io dev-dependencies.
set -euo pipefail

repo_url=${1:-https://github.com/gakonst/fastslhdsa}
rev=${2:-}
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
export CARGO_HOME="$work/cargo-home"
export CARGO_TARGET_DIR="$work/target"
export PYRAMID_CARGO_LOGGED=1

if [[ -n "$rev" ]]; then
  source_spec="git = \"$repo_url\", rev = \"$rev\""
else
  source_spec="git = \"$repo_url\""
fi

project="$work/project"
mkdir -p "$project/src" "$project/tests"
cat > "$project/Cargo.toml" <<EOF
[package]
name = "fastslhdsa-install-check"
version = "0.0.0"
edition = "2021"
publish = false

[dependencies]
fastslhdsa = { $source_spec, features = ["signature"] }
fastslhdsa-sys = { $source_spec }

[dev-dependencies]
serde_json = "1"

[workspace]
EOF
echo 'fn main() {}' > "$project/src/main.rs"

# Fetch, then find the installed copy of the crate to take its tests from.
cargo fetch --manifest-path "$project/Cargo.toml"
crate_dir=$(cargo metadata --format-version 1 --manifest-path "$project/Cargo.toml" |
  python3 -c 'import json,os,sys; m=json.load(sys.stdin); print(os.path.dirname(next(p["manifest_path"] for p in m["packages"] if p["name"]=="fastslhdsa")))')
# On Windows cargo reports C:\... paths; the mixed form C:/... works for both bash and cargo.
if command -v cygpath >/dev/null; then crate_dir=$(cygpath -m "$crate_dir"); fi
echo "installed crate: $crate_dir"
cp "$crate_dir"/tests/*.rs "$project/tests/"
cp "$crate_dir/examples/quickstart.rs" "$project/src/main.rs"
export FASTSLHDSA_VECTORS="$crate_dir/../../../vectors"

cargo test --release --manifest-path "$project/Cargo.toml"
cargo run --release --manifest-path "$project/Cargo.toml"
echo "git install of $repo_url${rev:+ at $rev}: tests and example passed"
