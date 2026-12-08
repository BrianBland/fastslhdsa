# fastslhdsa for Rust

Safe Rust API (`fastslhdsa`) and raw declarations (`fastslhdsa-sys`) for
fastslhdsa, a fast zero-allocation SLH-DSA (FIPS 205) library. Signing is
fault-hardened by default: every signature is checked before it is released.
`sign_with_options` with `Hardening::Unhardened` skips the checks (same bytes,
faster, no fault protection) for callers that explicitly opt out.

## Install

From the repository (the build compiles the native library from the Zig
sources, so [Zig 0.17.1](https://ziglang.org/download/) must be on `PATH`,
or named by `FASTSLHDSA_ZIG`):

```toml
[dependencies]
fastslhdsa = { git = "https://github.com/gakonst/fastslhdsa" }
# or pin a commit: { git = "https://github.com/gakonst/fastslhdsa", rev = "<sha>" }
```

Without Zig, point `FASTSLHDSA_LIB_DIR` at a directory holding a prebuilt
`libfastslhdsa.a` (Windows: `fastslhdsa_static.lib`) of your target (`zig build dist` output,
`zig-out/dist/<target>/lib`). Nothing is ever downloaded by the build.

Supported targets: x86_64 and aarch64 Linux (glibc and musl), macOS and
Windows. Any other target is a compile error naming the target.

## Quick start

```rust
use fastslhdsa::{SecretKey, Sha2_128s};

let secret_key = SecretKey::<Sha2_128s>::generate()?;
let signature = secret_key.sign(b"message")?;
assert!(secret_key.public_key().verify(b"message", &signature));
# Ok::<(), fastslhdsa::Error>(())
```

## Signer: the fastest path for many signatures

```rust
use fastslhdsa::{PreHash, SecretKey, Sha2_128s, Signer};

let secret_key = SecretKey::<Sha2_128s>::generate()?;
let signer = Signer::new(&secret_key)?; // threads + verified cache; Send + Sync
let signature = signer.sign_with_context(b"message", b"my-app v1")?;
assert!(signer.public_key().verify_with_context(b"message", b"my-app v1", &signature)?);
let digest_signed = signer.sign_prehash(b"large document", PreHash::Sha2_256)?;
signer.close()?; // or let it drop: threads joined, memory zeroized, then freed
# Ok::<(), fastslhdsa::Error>(())
```

Run the example: `cargo run --release --example quickstart`.

## API

| | |
| --- | --- |
| Parameter sets | zero-sized types `Sha2_128s` (default, `DefaultParameterSet`), `Sha2_128f`, `Sha2_192s`, `Sha2_192f`, `Sha2_256s`, `Sha2_256f`, `Shake_128s` ... `Shake_256f`; runtime enum `ParameterSetId` with names and sizes |
| Keys | `keygen::<P>()`, `keygen_from_seed::<P>(seed)`, `SecretKey::generate/from_seed/from_bytes`, `PublicKey::from_bytes` |
| Signing | `sign` (hedged), `sign_deterministic`, `sign_prehash(msg, PreHash)`, `sign_prehash_deterministic`, each with a `_with_context` variant, and `sign_with_options(msg, ctx, SignOptions { deterministic, prehash, hardening })`; on `SecretKey` and `Signer` |
| Verifying | `verify` / `verify_prehash` -> `bool`; `_with_context` and `verify_bytes` (untrusted bytes) -> `Result<bool, Error>` |
| Errors | `Error` with `kind()` (`ErrorKind`), `status()` and the library's `message()`; implements `std::error::Error` |

Features: `std` (default: `Signer`), `signature` (RustCrypto `Signer`,
`Verifier`, `Keypair`, `SignatureEncoding`), `build-from-source`. Without
`std` the crate is `no_std` (keys, one-shot signing, verification).

## What you cannot get wrong

- A public key where a secret key is expected, or a key or signature of one
  parameter set with another: compile errors (distinct generic types).
- Sizes are compile-time constants; parsing the wrong length is `ErrorKind::BadLength`.
- A secret key whose PK.root does not match is rejected at import (`KeyInconsistent`).
- `SecretKey` is not `Clone`, `Copy`, `Display` or serializable, prints as
  `SecretKey<SLH-DSA-SHA2-128s>(redacted)`, and is zeroized on drop; exporting
  needs the explicit `export_bytes()`, whose result is zeroized on drop too.
- Hedged signing is the default; deterministic and pre-hash signing are separately named.
- `verify` returns `false` for any invalid signature, including one of the
  wrong length; only an over-long context (more than 255 bytes) is an error.
- A closed signer cannot be used (`close` consumes it); a signer shared
  between threads serialises its calls, never racing.
- No raw integers for parameter sets, hash functions, threads or cache layers.
- The linked library's ABI version is checked before the first call.
- No global mutable state; all buffers are Rust slices, so the library never
  reads or writes past them.

Rust moves values by copying bytes, so a moved `SecretKey` may leave a copy
behind on the stack; keep long-lived keys in one place (for example a `Box`)
or use a `Signer`, whose key copy lives in native memory that never moves.

## Overhead

The binding adds no measurable cost over calling the C ABI directly.
`fastslhdsa-bench` alternates the two calls, 15 rounds each. These numbers are from
an AMD EPYC 9255 (4 vCPUs, avx512_sha code path) under other load (load average
3.3-3.7), SLH-DSA-SHA2-128s, with the process pinned to one CPU unless noted:

| Operation | C median / min (ms) | Rust median / min (ms) | Overhead median / min |
| --- | --- | --- | --- |
| sign, one-shot (hedged) | 35.565 / 33.259 | 34.894 / 32.955 | -1.9% / -0.9% |
| sign, Signer, 1 thread | 27.061 / 25.412 | 26.406 / 25.444 | -2.4% / +0.1% |
| sign, Signer, 4 threads (unpinned) | 12.641 / 9.417 | 10.742 / 8.831 | -15.0% / -6.2% |
| verify, 20 in a row | 0.806 / 0.759 | 0.835 / 0.761 | +3.5% / +0.3% |

Against the pure-Rust `slh-dsa` 0.2.0 crate with the same key (`--features rustcrypto`),
deterministic signing took 150.1 ms for `slh-dsa` against 34.1 ms for this crate, and
verification took 0.137 ms against 0.039 ms (medians).

## Tests and benchmark

```sh
cargo test --release --all-features   # ACVP vectors, round trips, misuse, C cross-checks
cargo run --release -p fastslhdsa-bench --features rustcrypto -- 15
```
