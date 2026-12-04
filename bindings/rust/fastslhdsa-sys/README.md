# fastslhdsa-sys

Raw declarations of the fastslhdsa C ABI (`include/fastslhdsa.h`, contract in
`docs/ABI.md` of [the repository](https://github.com/gakonst/fastslhdsa)), and
the static library they link. Use the safe `fastslhdsa` crate unless you need
the C functions themselves. The tests parse the header and fail on any
difference in a function signature or constant.

Where the static library comes from (`build.rs`, never a download):

1. `FASTSLHDSA_LIB_DIR`: a directory with the static library of the target
   (`libfastslhdsa.a`; `fastslhdsa_static.lib` on Windows, never the import library `fastslhdsa.lib`).
2. `prebuilt/<target>/` inside a crate packaged with prebuilt libraries, unless
   the `build-from-source` feature is on.
3. `zig build lib` from the Zig sources (the repository root of a git
   dependency, or `zig/` inside a packaged crate), with Zig 0.17.1 from
   `FASTSLHDSA_ZIG` or `zig` on `PATH`; a missing or wrong Zig is an error
   that says so. `FASTSLHDSA_ZIG_JOBS=<n>` limits Zig to n parallel jobs.

Supported targets: x86_64 and aarch64 Linux (glibc, musl), macOS and Windows
(MSVC and GNU). Others fail to compile with the target's name. On docs.rs
(`DOCS_RS` set) nothing is linked.
