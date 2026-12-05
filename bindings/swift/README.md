# FastSLHDSA for Swift

Swift bindings of fastslhdsa: SLH-DSA (FIPS 205) signatures over the library's
C ABI (docs/ABI.md). Every signature is fault-hardened inside the library.
Swift 6.0 or newer; tested on Linux (x86_64) with Swift 6.4.

## Install

The package is the repository itself (Package.swift at its root). Add it to
your Package.swift:

```swift
.package(url: "https://github.com/gakonst/fastslhdsa", branch: "master"),
// in your target: .product(name: "FastSLHDSA", package: "fastslhdsa")
```

On macOS the package needs macOS 10.15 or newer: set
`platforms: [.macOS(.v10_15)]` (or newer) in your Package.swift, since SwiftPM
defaults to 10.13 and refuses the dependency otherwise.

A git dependency carries no binaries, so build the native library once from
the checkout SwiftPM made (needs [Zig](https://ziglang.org/download/) 0.17.1 on
PATH or in `$ZIG`; nothing is downloaded) and point pkg-config at it:

```sh
swift package resolve
sh .build/checkouts/fastslhdsa/bindings/swift/scripts/build-native --prefix .fastslhdsa
export PKG_CONFIG_PATH=$PWD/.fastslhdsa/lib/pkgconfig
swift build
```

`build-native` builds the static library with `zig build lib` and writes
`fastslhdsa.pc`; the package links it statically, so the program needs
nothing at run time. With `--from-dist DIR` it takes prebuilt libraries from
a `zig build dist` tree (or an unpacked release archive) instead, after
checking them against its `SHA256SUMS`. Without `PKG_CONFIG_PATH` the build
stops with "fastslhdsa.h not found" and this instruction.

## Quick start

```swift
import FastSLHDSA

let pair = try FastSLHDSA.generateKey()                      // SLH-DSA-SHA2-128s
let signature = try FastSLHDSA.sign(message, using: pair.secretKey)
let ok = try FastSLHDSA.isValidSignature(signature, for: message, publicKey: pair.publicKey)
let bound = try FastSLHDSA.sign(message, using: pair.secretKey, context: Array("v1".utf8))
let again = try FastSLHDSA.signDeterministic(message, using: pair.secretKey)
let ph = try FastSLHDSA.signPreHashed(message, hash: .sha2_256, using: pair.secretKey)
```

Messages, contexts and signature bytes are any `ContiguousBytes`: `[UInt8]`,
`Data`, `UnsafeRawBufferPointer`. Every call has an `async` overload that runs
off the caller's actor.

## Signer: the fastest path

```swift
let signer = try Signer(pair.secretKey, threads: 4)   // cacheLayers: 2 by default
defer { signer.close() }                              // zeroizes; deinit does too
for message in messages {
    let signature = try signer.sign(message)
}
```

A `Signer` validates the key once, keeps a verified cache of the top
hypertree layers and runs its own threads. It is `Sendable`; calls on one
signer are serialised by a lock, so use one signer per task to sign in
parallel. After `close()` every call throws `.signerClosed`.

## What you cannot get wrong

- `PublicKey`, `SecretKey` and `Signature` are distinct types with checked
  lengths; a secret key cannot go where a public key is expected.
- `SecretKey` is `~Copyable`: one owner, its bytes zeroized when it goes out
  of scope or on `zeroize()`. It cannot be printed, interpolated, logged or
  encoded; `exportedBytes()` is the only way out. Loading one checks it
  against its PK.root (`.keyInconsistent`).
- Signing is hedged unless you call a `...Deterministic` method; pre-hash
  signing has its own methods and a `PreHash` enum, and the library hashes
  the message itself.
- `isValidSignature` returns `false` for any invalid signature, including one
  of the wrong length or of another parameter set; it throws only for
  programmer errors such as a context over 255 bytes.
- Every failure is a `FastSLHDSAError` with a `kind`, the library status and
  its message; parameter sets and hash functions are enums, never integers.
- The package checks the library's ABI version on first use and refuses to
  run on a mismatch.

## Apple platforms

macOS works through the same pkg-config path. For iOS, a release can attach
`FastSLHDSANative.xcframework.zip` (macOS arm64+x86_64, iOS arm64, iOS
simulator arm64+x86_64; assembled by scripts/xcframework.py without Xcode)
and set its url and checksum at the top of Package.swift; Apple platforms then
link it and need no Zig. See PACKAGING.md.

## Performance

Overhead of this binding over the C API, SLH-DSA-SHA2-128s, both called in
one process and interleaved call by call (FastSLHDSABench, 21 runs each,
pinned with `taskset -c 8-11`, Intel Xeon Platinum 8488C, library 0.1.0,
avx512_sha, release build; the machine was shared, load 65-127):

Two runs (run 1 / run 2), median in ms (min in parentheses):

| Operation | Swift | C | Overhead |
| --- | --- | --- | --- |
| one-shot sign | 93.34 (92.82) / 92.96 (92.62) | 93.35 (92.83) / 92.99 (92.63) | -0.02% / -0.03% |
| Signer sign, 1 thread | 70.43 (70.20) / 63.08 (54.97) | 70.47 (69.82) / 63.12 (54.94) | -0.06% / -0.06% |
| Signer sign, 4 threads | 16.97 (16.76) / 11.57 (11.42) | 16.96 (16.81) / 11.97 (11.42) | +0.06% / -3.41% |
| verify | 0.064 (0.064) / 0.050 (0.050) | 0.063 (0.063) / 0.050 (0.050) | +0.83% / +0.77% |

Absolute times moved between the runs with the machine's load; the
interleaved Swift-versus-C comparison is what this measures. Minimums agree
within 0.5% for signing.
The binding adds one copy of the output signature and, for verify, about
0.4 us per call.

## Example, tests, benchmark

From the repository root, after `build-native` (default prefix
bindings/swift/.native):

```sh
export PKG_CONFIG_PATH=$PWD/bindings/swift/.native/lib/pkgconfig
swift run --scratch-path bindings/swift/.build FastSLHDSAExample
swift test --scratch-path bindings/swift/.build            # FASTSLHDSA_KAT=full: every set
swift run -c release --scratch-path bindings/swift/.build FastSLHDSABench
bindings/swift/scripts/test-installed                       # as a git dependency
```

The tests run the NIST ACVP vectors of vectors/acvp (keyGen of every set,
deterministic sigGen and sigVer of SHA2-128s), the conformance vectors of
vectors/formal for all 12 sets, a round trip of all 12 sets,
the misuse cases, and cross-checks against the C functions directly.

## License

MIT OR Apache-2.0, as the repository (LICENSE-MIT, LICENSE-APACHE at its root).
SwiftPM has no license field; the git checkout carries both files.
