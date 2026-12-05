# Packaging the Rust crates

Two crates in one Cargo workspace (`bindings/rust/Cargo.toml`):

| Crate | Directory | What |
| --- | --- | --- |
| `fastslhdsa-sys` | `fastslhdsa-sys/` | raw C ABI declarations, links `libfastslhdsa.a` (`links = "fastslhdsa"`) |
| `fastslhdsa` | `fastslhdsa/` | the safe API; depends on `fastslhdsa-sys` by path and `=version` |

`bench/` (`fastslhdsa-bench`, `publish = false`) is not a package.

## Primary: git dependency on the repository

Users write

```toml
fastslhdsa = { git = "https://github.com/gakonst/fastslhdsa" }            # default branch
fastslhdsa = { git = "https://github.com/gakonst/fastslhdsa", tag = "v0.1.0" }
```

Cargo finds both crates by name inside the repository. There is nothing to
build or upload: a commit or tag on GitHub is the release.

- **Native library**: `fastslhdsa-sys/build.rs` runs
  `zig build lib -Doptimize=ReleaseFast -Dtarget=<zig target>` at the
  repository root of the checkout, with `--prefix` and `--cache-dir` in
  Cargo's `OUT_DIR` (the checkout is not written to), and links the static
  library. Zig comes from `FASTSLHDSA_ZIG` or `zig` on `PATH` and must be the
  version of `minimum_zig_version` in build.zig.zon; anything else is a build
  error that says what to install. Nothing is downloaded.
- **Without Zig**: `FASTSLHDSA_LIB_DIR=<dir>` links a prebuilt static library
  from `<dir>` instead, for example a `zig build dist` output
  `zig-out/dist/<target>/lib` or the same directory of a GitHub release
  asset the user downloaded and checked against `SHA256SUMS` themselves.
- **Target map** (Rust `target_arch`/`target_os`/`target_env` -> dist target):
  x86_64/aarch64 linux gnu -> `<arch>-linux-gnu` (built as glibc 2.17),
  linux musl -> `<arch>-linux-musl`, macos -> `<arch>-macos`,
  windows gnu/gnullvm -> `<arch>-windows-gnu` (`bcrypt` linked), windows msvc ->
  `<arch>-windows-msvc`, always built from source (the GNU library calls MinGW's
  stack probe and bundles a compiler_rt object that MSVC's link.exe rejects).
  Any other target, wasm32 included, is a `compile_error!` naming it.
- **TEST (from a clean environment, against the installed copy)**:

  ```sh
  bindings/rust/scripts/test-git-install.sh [REPO_URL] [REV]
  # e.g. bindings/rust/scripts/test-git-install.sh file://$PWD HEAD   (a local clone stands in for GitHub)
  #      bindings/rust/scripts/test-git-install.sh https://github.com/gakonst/fastslhdsa v0.1.0
  ```

  It makes a temporary project with a fresh `CARGO_HOME` that depends on
  both crates by git URL, copies the tests and the example out of the
  checkout Cargo fetched, and runs `cargo test --release` (ACVP vectors from
  the checkout's `vectors/`, round trips, misuse, C cross-checks, RustCrypto
  traits) and `cargo run --release` (the example). Needs Zig 0.17.1 on PATH
  (or `FASTSLHDSA_ZIG`), cargo, python3, and crates.io access for
  `serde_json`/`signature`. Runs on Linux, macOS and Windows (Git Bash).

- **Test of the working tree** (developers): `cd bindings/rust && cargo test --release --all-features`,
  plus `cargo clippy --all-features --all-targets -- -D warnings`, `cargo fmt --check`,
  `cargo doc --no-deps --all-features`.

## Version

The only literals, all in `bindings/rust/Cargo.toml` (rewrite each from build.zig.zon):

```
[workspace.package]
version = "0.1.0"                                                                  # ^version = "(?P<v>[^"]+)"$
fastslhdsa-sys = { path = "fastslhdsa-sys", version = "=0.1.0" }                   # ^fastslhdsa-sys = \{ path = "fastslhdsa-sys", version = "=(?P<v>[^"]+)" \}$
fastslhdsa = { path = "fastslhdsa", version = "=0.1.0", default-features = false } # ^fastslhdsa = \{ path = "fastslhdsa", version = "=(?P<v>[^"]+)", default-features = false \}$
```

`fastslhdsa-sys/Cargo.toml`, `fastslhdsa/Cargo.toml` and `bench/Cargo.toml`
use `version.workspace = true` and carry no literal (list them as
unversioned). `Cargo.lock` is not committed (gitignored), so no lockfile
embeds the version.

## Secondary: crates.io (documented, unused)

Not published; kept so a registry release is one command away.

- **Dist targets consumed**: `x86_64-linux-gnu`, `x86_64-linux-musl`,
  `aarch64-linux-gnu`, `aarch64-linux-musl`, `x86_64-macos`, `aarch64-macos`,
  `x86_64-windows-gnu`, `aarch64-windows-gnu` (not wasm32). From each,
  `<dist>/<target>/lib/libfastslhdsa.a` (Windows: `fastslhdsa_static.lib`, never the import library `fastslhdsa.lib`) goes to
  `fastslhdsa-sys/prebuilt/<target>/` inside the crate; the Zig sources
  (build.zig, build.zig.zon, src/, include/, tools/) go to `fastslhdsa-sys/zig/`
  for the `build-from-source` feature. Both directories are gitignored and
  listed in the crate's `include`. `build.rs` prefers `prebuilt/<target>/`
  unless `build-from-source` is on.
- **PACKAGE** (no Zig): `bindings/rust/scripts/package.sh DIST_DIR OUT_DIR` writes
  `fastslhdsa-sys-<version>.crate` and `fastslhdsa-<version>.crate` to `OUT_DIR`.
  crates.io limits a .crate to 10 MB. The x86_64-linux-gnu static library alone is
  7.2 MB (ReleaseFast, every runtime-dispatched core variant), so eight targets do
  not fit as they are. Before a registry release, strip the libraries or ship fewer
  targets per crate. The .crate size has not been measured.
- **Publish** (order matters): `cd bindings/rust && cargo publish -p fastslhdsa-sys && cargo publish -p fastslhdsa`
  (after `package.sh` populated `prebuilt/` and `zig/`). A dry run of both:
  `cargo publish --workspace --exclude fastslhdsa-bench --dry-run --allow-dirty`.
