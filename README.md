# fastslhdsa

Fast, zero-allocation SLH-DSA (FIPS 205) signatures in Zig, with a C ABI and
bindings for Rust, Go, Python, Node.js and browsers, Java and Kotlin, C#/.NET,
Ruby and Swift, plus an on-chain verifier in Solidity.

- All 12 FIPS 205 parameter sets (SHA-2 and SHAKE, 128/192/256, small and fast),
  byte-identical to the standard, pure and pre-hash (HashSLH-DSA) signing,
  hedged and deterministic.
- No allocator and no dependencies: the library uses only the Zig standard
  library and caller-provided memory.
- Signing is fault-hardened by default: tree roots and the FORS public key are
  computed twice and compared before they are signed, cached layers are
  checked against PK.root, and every signature is verified before it is
  released ([docs/HARDENING.md](docs/HARDENING.md)). Signing without these
  checks (same bytes, about twice as fast) is an explicit opt-in under its own
  name: `SlhDsa(p).Unhardened`, the C ABI's `*_unhardened` functions, Rust's
  `Hardening::Unhardened`.
- A Signer handle signs on several threads and caches the top hypertree layers
  of its key; one-shot functions need no setup.
- One binary per architecture picks its SHA-256 and SHA-512 code paths
  (AVX-512, SHA-NI, AVX2, Armv8.2 SHA3, Armv8 SHA2, portable) from the running CPU.

## Install

| Language | From GitHub | Guide |
| --- | --- | --- |
| Zig | `zig fetch --save git+https://github.com/gakonst/fastslhdsa` | [Quick start](#quick-start) |
| C, C++ | `git clone https://github.com/gakonst/fastslhdsa && cd fastslhdsa && zig build lib` | [docs/ABI.md](docs/ABI.md) |
| Rust | `cargo add fastslhdsa --git https://github.com/gakonst/fastslhdsa` | [bindings/rust](bindings/rust/README.md) |
| Go | `go get github.com/gakonst/fastslhdsa/bindings/go@latest` | [bindings/go](bindings/go/README.md) |
| Python | `pip install 'fastslhdsa @ git+https://github.com/gakonst/fastslhdsa#subdirectory=bindings/python'` | [bindings/python](bindings/python/README.md) |
| Node.js, browsers | `git clone --depth 1 https://github.com/gakonst/fastslhdsa && cd fastslhdsa/bindings/node && npm install && npm pack` | [bindings/node](bindings/node/README.md) |
| Java, Kotlin | Gradle source dependency on `bindings/java` | [bindings/java](bindings/java/README.md) |
| C#, .NET | `dotnet add reference fastslhdsa/bindings/dotnet/src/FastSlhDsa/FastSlhDsa.csproj` (in a clone) | [bindings/dotnet](bindings/dotnet/README.md) |
| Ruby | `gem "fastslhdsa", git: "https://github.com/gakonst/fastslhdsa", glob: "bindings/ruby/*.gemspec"` | [bindings/ruby](bindings/ruby/README.md) |
| Swift | `.package(url: "https://github.com/gakonst/fastslhdsa", branch: "master")` | [bindings/swift](bindings/swift/README.md) |
| Solidity | `forge install gakonst/fastslhdsa` | [solidity](solidity/README.md) |

Every binding builds the library from source with [Zig 0.17.1](https://ziglang.org/download/)
(Python fetches it as a build dependency; Go release tags carry prebuilt libraries).
Each guide has the details, the full API and the platforms it is tested on.

## Quick start

Zig (`build.zig`: `exe.root_module.addImport("fastslhdsa", b.dependency("fastslhdsa", .{ .target = target, .optimize = optimize }).module("fastslhdsa"))`):

```zig
const std = @import("std");
const fastslhdsa = @import("fastslhdsa");
const Scheme = fastslhdsa.SlhDsaSha2_128s;

pub fn main(init: std.process.Init) !void {
    const io = init.io;
    var seeds: [3]Scheme.Seed = undefined; // SK.seed, SK.prf, PK.seed
    try io.randomSecure(std.mem.asBytes(&seeds));
    const key_pair = Scheme.keyGenInternal(&seeds[0], &seeds[1], &seeds[2]);

    var opt_rand: Scheme.Seed = undefined; // hedged signing; null signs deterministically
    try io.randomSecure(&opt_rand);
    var signature: Scheme.Signature = undefined;
    try Scheme.sign(&key_pair.secret_key, "message", "", &opt_rand, &signature);
    std.debug.assert(try Scheme.verify(&key_pair.public_key, "message", "", &signature));
}
```

Python:

```python
import fastslhdsa

public_key, secret_key = fastslhdsa.keygen()            # SLH-DSA-SHA2-128s
signature = fastslhdsa.sign(secret_key, b"message")    # hedged (randomized)
assert fastslhdsa.verify(public_key, b"message", signature)

with fastslhdsa.Signer(secret_key, threads=4) as signer:  # threads and a key cache
    signature = signer.sign(b"message")
```

## Performance

Every number here is measured on this repository's code by one command,
`bench/run`, which drives a small harness per language
([bench/bindings](bench/bindings/README.md)) through that language's public
API; `scripts/charts` draws the charts from `bench/results/`,
[docs/charts/results.md](docs/charts/results.md) lists every value with its
minimum, and [docs/charts](docs/charts/README.md) shows every chart of every
machine measured. Timings are for SLH-DSA-SHA2-128s and a 32-byte message unless a
chart names another parameter set. Signing is hardened
([docs/HARDENING.md](docs/HARDENING.md)): every signature timed here was
checked before it was released, unless a row says unhardened.

### Languages

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/charts/sign-linux-x86_64-xeon-8488c-dark.svg">
  <img alt="Signing time by language on Linux, Intel Xeon Platinum 8488C" src="docs/charts/sign-linux-x86_64-xeon-8488c-light.svg" width="880">
</picture>

Intel Xeon Platinum 8488C (Sapphire Rapids, 192 logical CPUs, Linux): median of 5
interleaved rounds of 15 runs per language; one-shot signing and the one-thread
Signer pinned to one core, Signers with 4 or 16 threads to as many cores.
WebAssembly runs in Node.js on one thread, with a one-layer key cache (the
binding's WebAssembly default).

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/charts/verify-linux-x86_64-xeon-8488c-dark.svg">
  <img alt="Verification time by language on Linux, Intel Xeon Platinum 8488C" src="docs/charts/verify-linux-x86_64-xeon-8488c-light.svg" width="880">
</picture>

Same machine and method, 750 verifications per language.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/charts/keygen-linux-x86_64-xeon-8488c-dark.svg">
  <img alt="Key generation time by language on Linux, Intel Xeon Platinum 8488C" src="docs/charts/keygen-linux-x86_64-xeon-8488c-light.svg" width="880">
</picture>

Same machine and method.

### Threads and parameter sets

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/charts/threads-linux-x86_64-xeon-8488c-dark.svg">
  <img alt="Signing time by thread count on Linux, Intel Xeon Platinum 8488C" src="docs/charts/threads-linux-x86_64-xeon-8488c-light.svg" width="880">
</picture>

The Zig Signer (two cached layers) on the same machine, median of 5 rounds of
15 runs, its threads on distinct physical cores of one socket up to 48 and on
their hyperthreads beyond.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/charts/sets-sign-linux-x86_64-xeon-8488c-dark.svg">
  <img alt="Signing time by parameter set on Linux, Intel Xeon Platinum 8488C" src="docs/charts/sets-sign-linux-x86_64-xeon-8488c-light.svg" width="880">
</picture>

All 12 parameter sets through the Zig API on the same machine, median of 3
rounds of 11 runs.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/charts/sets-verify-linux-x86_64-xeon-8488c-dark.svg">
  <img alt="Verification time by parameter set on Linux, Intel Xeon Platinum 8488C" src="docs/charts/sets-verify-linux-x86_64-xeon-8488c-light.svg" width="880">
</picture>

Same machine and method, 330 verifications per set.

### A shared machine

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/charts/sign-linux-x86_64-epyc-9255-dark.svg">
  <img alt="Signing time by language on Linux, AMD EPYC 9255" src="docs/charts/sign-linux-x86_64-epyc-9255-light.svg" width="880">
</picture>

AMD EPYC 9255 (Zen 5, 5 logical CPUs of a machine shared with other work,
Linux): the fastest of 5 interleaved rounds of 9 runs, since medians there move
with the load.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/charts/verify-linux-x86_64-epyc-9255-dark.svg">
  <img alt="Verification time by language on Linux, AMD EPYC 9255" src="docs/charts/verify-linux-x86_64-epyc-9255-light.svg" width="880">
</picture>

Same machine and method.

### GitHub runners

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/charts/runners-sign-dark.svg">
  <img alt="Zig signing time by GitHub runner" src="docs/charts/runners-sign-light.svg" width="880">
</picture>

The six GitHub-hosted runners of [bench.yml](.github/workflows/bench.yml), each
with the CPU model the job reported: ubuntu-24.04 (Intel Xeon 6975P-C), ubuntu-24.04-arm
(Neoverse-N2), macos-15 (Apple M1, virtual), macos-15-intel (Intel Core i7-8700B),
windows-2025 (AMD EPYC 7763) and windows-11-arm (Cobalt 100), with 3 or 4 vCPUs;
medians of 9 interleaved rounds of 15 runs on shared runners, which are noisy and
change hardware between runs. On windows-11-arm the native Zig build is about 9 times
slower than the other languages there, which call the C library (98 ms per one-shot
signature); [docs/charts](docs/charts/README.md) shows every language on each runner.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/charts/runners-verify-dark.svg">
  <img alt="Zig verification time by GitHub runner" src="docs/charts/runners-verify-light.svg" width="880">
</picture>

Same runners and method.

### Other SLH-DSA implementations

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/charts/compare-sign-dark.svg">
  <img alt="Signing time of SLH-DSA libraries on Linux, Intel Xeon Platinum 8488C" src="docs/charts/compare-sign-light.svg" width="880">
</picture>

Every library on the Xeon 8488C by one method (`bench/compare/run`): SLH-DSA-SHA2-128s,
hedged signing, median of 3 interleaved rounds (45 signatures), one thread
pinned to one core or 16 threads to 16 cores. Versions, build flags and
sources are in [bench/compare/LIBRARIES.md](bench/compare/LIBRARIES.md).
Of these, only fastslhdsa checks a signature before releasing it; the
others sign without a self-check (LIBRARIES.md cites the code for each). For a
like-for-like view the chart also shows fastslhdsa signing without its
self-checks (the explicit unhardened mode, docs/HARDENING.md); the default
signing path of the API and the C ABI is the hardened one.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/charts/compare-verify-dark.svg">
  <img alt="Verification time of SLH-DSA libraries on Linux, Intel Xeon Platinum 8488C" src="docs/charts/compare-verify-light.svg" width="880">
</picture>

Same machine and method, 600 verifications per library.

### Solidity verifier

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/charts/gas-dark.svg">
  <img alt="Gas of on-chain verification by parameter set" src="docs/charts/gas-light.svg" width="880">
</picture>

Gas of `verify` in the [Solidity verifier](solidity/README.md) per SHA-2
parameter set, compiled by solc and by Solar (`bench/gas/run`: median over the
checked-in signatures, EVM osaka), and the calldata gas of a call carrying the
signature; the dashed line is the per-transaction gas limit of EIP-7825.

## Language bindings

### Python

```sh
pip install 'fastslhdsa @ git+https://github.com/gakonst/fastslhdsa#subdirectory=bindings/python'
```

Compiles the library with Zig from the `ziglang` build dependency; nothing to
preinstall. See [bindings/python](bindings/python/README.md).

### Ruby

```ruby
# Gemfile
gem "fastslhdsa", git: "https://github.com/gakonst/fastslhdsa", glob: "bindings/ruby/*.gemspec"
```

Builds the library with Zig (on `PATH` or `$ZIG`) at `bundle install`. See
[bindings/ruby](bindings/ruby/README.md).

### Go

```sh
go get github.com/gakonst/fastslhdsa/bindings/go@latest
```

Release tags `bindings/go/vX.Y.Z` carry the static library for Linux (glibc
and musl), macOS and Windows on x86_64 and arm64, linked through cgo; a source
checkout builds it with `go generate`. See [bindings/go](bindings/go/README.md).

### Rust

```toml
[dependencies]
fastslhdsa = { git = "https://github.com/gakonst/fastslhdsa" }
```

Builds the library from the Zig sources with Zig 0.17.1 on `PATH` (or links a
prebuilt one from `FASTSLHDSA_LIB_DIR`). See [bindings/rust](bindings/rust/README.md).

### Node.js, browsers, Deno, Bun

```sh
git clone --depth 1 https://github.com/gakonst/fastslhdsa
cd fastslhdsa/bindings/node && npm install && npm pack   # needs Zig 0.17.1
npm install /path/to/fastslhdsa/bindings/node/fastslhdsa-0.1.0.tgz   # in your project
```

A Node-API addon in Node.js and WebAssembly elsewhere, with TypeScript types.
See [bindings/node](bindings/node/README.md).

### .NET

```sh
git clone https://github.com/gakonst/fastslhdsa
dotnet add reference fastslhdsa/bindings/dotnet/src/FastSlhDsa/FastSlhDsa.csproj
```

The first build compiles the library with Zig (`zig` on `PATH` or `ZIG`). See
[bindings/dotnet](bindings/dotnet/README.md).

### Java and Kotlin

```kotlin
// settings.gradle.kts
sourceControl {
    gitRepository(uri("https://github.com/gakonst/fastslhdsa.git")) {
        producesModule("io.github.gakonst:fastslhdsa")
        rootDir = "bindings/java"
    }
}
// build.gradle.kts
dependencies { implementation("io.github.gakonst:fastslhdsa") { version { branch = "master" } } }
```

One Java 11+ jar over JNI; the build compiles the library with Zig (`zig` on
`PATH` or `ZIG`). Maven users run `./gradlew publishToMavenLocal` in a clone.
See [bindings/java](bindings/java/README.md).

### Swift

```swift
.package(url: "https://github.com/gakonst/fastslhdsa", branch: "master")
```

Product `FastSLHDSA`. Build the native library once with Zig from the
dependency checkout (`bindings/swift/scripts/build-native`) and point
pkg-config at it. See [bindings/swift](bindings/swift/README.md).

## Documentation

- [docs/ABI.md](docs/ABI.md): the C ABI every binding builds on.
- [docs/HARDENING.md](docs/HARDENING.md): how signing is protected against faults.
- [docs/FORMAL.md](docs/FORMAL.md): the Lean specification and what is proved.
- [docs/RELEASING.md](docs/RELEASING.md): versions and releases.
- [solidity/README.md](solidity/README.md): the on-chain verifier.
- [bench/bindings/README.md](bench/bindings/README.md): how the benchmarks measure.
