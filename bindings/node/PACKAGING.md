# Packaging the npm package `fastslhdsa`

Package directory: `bindings/node`. Package name: `fastslhdsa`. Node >= 18.
No runtime dependencies and no lockfile.

## Primary path: install from the git repository (no registry)

npm cannot install a subdirectory of a git repository, so the documented
install builds from a clone. Zig 0.17.1 must be on `PATH` (or in `$ZIG`);
without it the install stops and says so. Nothing is downloaded.

```sh
git clone --depth 1 https://github.com/gakonst/fastslhdsa
cd fastslhdsa/bindings/node
npm install          # runs scripts/install.mjs -> scripts/build-native.mjs:
                     #   zig build dist-<host> dist-wasm32-freestanding (prefix build/zig-out)
                     #   zig cc the addon -> prebuilds/<host-target>/fastslhdsa.node
                     #   strip and copy the wasm -> lib/fastslhdsa.wasm; generate lib/core.cjs and .d.ts
npm pack             # fastslhdsa-<version>.tgz: host addon + wasm, installs offline anywhere
cd /your/project && npm install /path/to/fastslhdsa-<version>.tgz
```

pnpm installs the subdirectory straight from git, building the same way:
`pnpm add "github:gakonst/fastslhdsa#path:/bindings/node"`.

Test of this path from a clean environment (a local clone stands in for GitHub):
`node bindings/node/scripts/test-git-install.mjs <repo-url-or-path>` clones the
repository into a temporary directory, runs `npm install` and `npm pack` in
`bindings/node`, then runs `scripts/test-installed.mjs` on that tarball.

## Secondary path: one tarball with every platform (release asset or registry)

Ready but unused. Consumed dist targets and where they go:

| zig-out/dist/<target>/ | used file | in the package |
| --- | --- | --- |
| x86_64-linux-gnu | lib/libfastslhdsa.a, include/fastslhdsa.h | prebuilds/x86_64-linux-gnu/fastslhdsa.node |
| x86_64-linux-musl | lib/libfastslhdsa.a | prebuilds/x86_64-linux-musl/fastslhdsa.node |
| aarch64-linux-gnu | lib/libfastslhdsa.a | prebuilds/aarch64-linux-gnu/fastslhdsa.node |
| aarch64-linux-musl | lib/libfastslhdsa.a | prebuilds/aarch64-linux-musl/fastslhdsa.node |
| x86_64-macos | lib/libfastslhdsa.a | prebuilds/x86_64-macos/fastslhdsa.node |
| aarch64-macos | lib/libfastslhdsa.a | prebuilds/aarch64-macos/fastslhdsa.node |
| x86_64-windows-gnu | lib/fastslhdsa_static.lib | prebuilds/x86_64-windows-gnu/fastslhdsa.node |
| aarch64-windows-gnu | lib/fastslhdsa_static.lib | prebuilds/aarch64-windows-gnu/fastslhdsa.node |
| wasm32-freestanding | lib/fastslhdsa.wasm | lib/fastslhdsa.wasm (.debug_* sections stripped) |

Each addon links the static library, so it is one self-contained file. The
loader (lib/native.cjs) picks `prebuilds/<target>` from process.platform,
process.arch and (Linux) glibc vs musl, and fails with a clear message when
the file is missing; it never falls back to wasm.

1. PREBUILD (needs Zig: run it in the job that ran `zig build dist`; zig cc
   compiles the small addon C file in seconds per target):
   `node bindings/node/scripts/prebuild.mjs zig-out/dist <addons-dir>`
   writes `<addons-dir>/<target>/fastslhdsa.node` for the eight native targets.
2. PACKAGE (no Zig; Node >= 18 and npm):
   `node bindings/node/scripts/package.mjs zig-out/dist <addons-dir> <out-dir>`
   copies the addons and the stripped wasm in, generates lib/core.cjs and the
   .d.ts files, runs `npm pack` and prints the tarball path
   (`<out-dir>/fastslhdsa-<version>.tgz`).
3. TEST-INSTALLED (any OS with Node >= 18):
   `node bindings/node/scripts/test-installed.mjs <tarball> vectors`
   installs the tarball into a fresh temporary project and runs the example and
   the whole test suite (ACVP vectors, all sets, misuse, native vs wasm) against
   the installed package. Set `FASTSLHDSA_C_HELPER` to a built `c_helper` to include the C cross-check.
4. PUBLISH (not done; no account): `npm publish <tarball> --access public`.
   As a GitHub release asset instead: users run
   `npm install https://github.com/gakonst/fastslhdsa/releases/download/v<version>/fastslhdsa-<version>.tgz`
   and npm records its sha512 integrity in their lockfile.

## Version

One file carries the version: `bindings/node/package.json`, the line
`  "version": "0.1.0",` (listed in scripts/set-version). No lockfile.

## Tests in the source tree

`npm run build:native` (Zig; also builds build/c_helper and build/bench_c),
then `npm test`. `FASTSLHDSA_KAT=full` runs every ACVP case.
