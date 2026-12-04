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
deterministic sigGen and sigVer of SHA2-128s), a round trip of all 12 sets,
the misuse cases, and cross-checks against the C functions directly.
