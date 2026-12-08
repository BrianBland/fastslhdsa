# fastslhdsa C ABI

The contract every language binding follows. Read it with
[include/fastslhdsa.h](../include/fastslhdsa.h); nothing else is needed.

## Build and load

- `zig build lib` builds `zig-out/lib/libfastslhdsa.a` and the shared library
  (`libfastslhdsa.so`, `.dylib`, `fastslhdsa.dll` with `fastslhdsa.lib`) plus
  `zig-out/include/fastslhdsa.h`. `-Dtarget=<triple>` cross-builds;
  `zig build dist` builds every release target into `zig-out/dist/<target>/`
  with `zig-out/dist/SHA256SUMS`. wasm32 builds `fastslhdsa.wasm` (see below).
- iOS (aarch64-ios, aarch64-ios-simulator, x86_64-ios-simulator; iOS 13.0+)
  ships only the static library, for an XCFramework.
- On Windows the static library is `fastslhdsa_static.lib` (`fastslhdsa.lib`
  is the DLL's import library); define `FASTSLHDSA_STATIC` before including
  the header when linking the static one.
- Every call needs at most 256 KiB of the calling thread's stack (measured:
  at most 128 KiB for every parameter set, one-shot and signer calls; the
  C tests sign on a 256 KiB thread). The library's thread-local storage is
  under 128 bytes per thread, and it installs no signal handlers.
- One x86_64 or aarch64 binary runs on every CPU of its architecture: the
  library picks its SHA-256 code path (AVX-512, SHA-NI, AVX2, Armv8.2 SHA3, Armv8 SHA2,
  portable) from the running CPU at the first call.
  `fastslhdsa_cpu_variant()` names the choice. A build with `-Dcpu=...` is
  fixed to that CPU and reports `target`.
- At load time call `fastslhdsa_check_abi(FASTSLHDSA_ABI_VERSION)` with the
  ABI version the binding was written for, and refuse to run on anything but
  `FASTSLHDSA_OK`. The ABI version changes on any incompatible change.

## Calling convention

- Only integers, pointers and lengths cross the boundary: no structs, no
  callbacks, no global state a caller must set up, no allocation. Every
  buffer is caller memory, passed as a pointer and a `size_t` length.
- Every function that can fail returns `int32_t`: `FASTSLHDSA_OK` (0) or a
  negative `FASTSLHDSA_ERR_*` status. `fastslhdsa_status_string(status)`
  gives a static English message. No function aborts on any argument
  value; a pointer that does not point to as many bytes as its length says
  is the one thing the library cannot detect.
- Input pointers may be NULL only with length 0 (empty message, empty
  context). Output pointers are never NULL.
- Key, seed and public key lengths must be exact (`FASTSLHDSA_ERR_BAD_LENGTH`).
  A signature output needs `sig_capacity >= signature bytes`
  (`FASTSLHDSA_ERR_BUFFER_TOO_SMALL`); on success `*sig_len_out` is the
  signature length and the rest of the buffer is zeroed.
- On any error all outputs of the call are zeroed and `*sig_len_out` is 0,
  except `FASTSLHDSA_ERR_OVERLAP` (an output overlaps another buffer of the
  call), which writes nothing.
- Parameter sets are `FASTSLHDSA_SHA2_128S` (1) to `FASTSLHDSA_SHAKE_256F` (12);
  0 is never valid. Sizes come from the header macros or
  `fastslhdsa_*_bytes(param)` (0 for an unknown param).

## Statuses a binding maps

| Status | Meaning | Binding raises |
| --- | --- | --- |
| `OK` | success | - |
| `ERR_INVALID_SIGNATURE` | verification failed (also: wrong signature length) | `verify` returns false |
| `ERR_FAULT_DETECTED`, `ERR_CACHE_MISMATCH` | a signing self-check failed; nothing released | a distinct error; retrying is allowed, repeated failures mean broken hardware |
| `ERR_RANDOM_UNAVAILABLE` | OS randomness failed | a distinct error |
| `ERR_KEY_INCONSISTENT` | secret key does not match its PK.root | invalid key error |
| `ERR_BUSY` | signer in use by another call | a distinct error (concurrent use of one signer) |
| `ERR_BAD_HANDLE` | signer closed or never initialized | use-after-close error |
| any other | argument error | argument / value error |

## Randomness, hedged and deterministic signing

- `fastslhdsa_keygen` and the hedged signing functions draw fresh OS
  randomness inside the library (getrandom on Linux, getentropy on macOS,
  BCryptGenRandom on Windows, the host's `random_fill` import on wasm32). There
  is no fallback: failure is `FASTSLHDSA_ERR_RANDOM_UNAVAILABLE`.
- `fastslhdsa_sign` is hedged (n fresh random bytes per signature, the FIPS 205
  default). `fastslhdsa_sign_deterministic` is the deterministic variant: the
  same key, message and context give the same bytes. Bindings make hedged the
  default and give deterministic signing its own explicitly named function.
- `fastslhdsa_keygen_from_seed` takes SK.seed || SK.prf || PK.seed (3n bytes).
- Pre-hash (HashSLH-DSA) functions take the message and a
  `FASTSLHDSA_PREHASH_*` function; the library computes the digest.
- The context is at most 255 bytes (`FASTSLHDSA_ERR_CONTEXT_TOO_LONG`).

## Hardening

Every signature of `fastslhdsa_sign*` and `fastslhdsa_signer_sign*` is
self-checked before release: tree roots computed twice and compared, the
signature verified. The same eight functions with the suffix `_unhardened`
(`fastslhdsa_sign_unhardened`, `fastslhdsa_signer_sign_prehash_deterministic_unhardened`,
...) take the same arguments, return the same bytes and skip these checks:
an explicit opt-in, never a default (docs/HARDENING.md). The one-shot
functions, hardened or not, validate the secret key (PK.root recomputed) on
every call; a signer validates it once and always builds its cache checked.

## Signer handle

For repeated signing with one key: threads plus a verified cache of the top
hypertree layers.

1. `size = fastslhdsa_signer_size(param, cache_layers)` (`cache_layers` 0, 1 or 2;
   2 costs about 0.5-1.3 MiB for the s sets and gives the fastest signing).
   Allocate `size` bytes with any alignment, off any moving garbage-collected
   heap (native memory, a direct or pinned buffer).
2. `fastslhdsa_signer_init(memory, size, param, sk, sk_len, thread_count, cache_layers)`.
   `thread_count` 0 runs min(logical CPUs, `FASTSLHDSA_THREADS_AUTO_MAX` = 8)
   threads, 1 runs no extra thread, at most `FASTSLHDSA_THREADS_MAX` (16);
   wasm32 accepts only 0 and 1. Init with a cache takes much longer than one
   signature.
3. `fastslhdsa_signer_sign*(memory, ...)` and `fastslhdsa_signer_public_key`.
4. `fastslhdsa_signer_destroy(memory)` joins the threads and zeroizes the whole
   memory; then free it. Never free or move the memory before destroy
   returns `OK`.

Thread safety: a signer may be called from any thread, one call at a time.
A second concurrent call on the same signer (including destroy) returns
`FASTSLHDSA_ERR_BUSY` without waiting. After destroy every signer call
returns `FASTSLHDSA_ERR_BAD_HANDLE`. Do not use a signer in a forked child.
All free functions are thread-safe and reentrant.

## Zeroization

The library zeroizes its own copies of secrets. The caller owns its secret
key buffers: wipe them with `fastslhdsa_zeroize(ptr, len)`, which the
compiler cannot remove.

## What every binding exposes

Idiomatic names are fine; the behaviour is fixed.

- `ParameterSet` (enum of the 12 sets, with sizes and name), `PreHash` (enum of
  the 12 functions).
- `keygen(set) -> (public_key, secret_key)`,
  `keygen_from_seed(set, seed) -> (public_key, secret_key)`.
- `sign(set, secret_key, message, context=b"") -> signature` (hedged),
  `sign_deterministic(...)`, `sign_prehash(set, prehash, ...)`,
  `sign_prehash_deterministic(...)`.
- `verify(set, public_key, message, signature, context=b"") -> bool` and
  `verify_prehash(...) -> bool`: true only for `OK`, false for
  `ERR_INVALID_SIGNATURE`, an exception for anything else.
- `Signer(set, secret_key, threads=0, cache_layers=2)` with `sign`,
  `sign_deterministic`, `sign_prehash`, `sign_prehash_deterministic`,
  `public_key` and `close()` (idempotent; also run by the language's
  scope/finalizer mechanism; calls after close raise). The binding owns the
  signer memory and frees it only after destroy returned `OK`.
- Errors as typed exceptions (or result types) carrying the status code and
  `fastslhdsa_status_string`.
- Optional: unhardened signing (the `*_unhardened` functions) only behind an
  explicit argument or name (Rust: `Hardening::Unhardened`); the plain
  signing calls stay hardened.

## Cost of the C ABI

Measured through the C ABI against the Zig API on the same build
(SHA2-128s, Intel Xeon Platinum 8488C, pinned): one-shot `fastslhdsa_sign`
60.3 ms (Zig sequential hardened signing 55.7 ms; the difference is the
secret-key check that recomputes PK.root on every one-shot call); a signer
56.8 ms on 1 thread, 14.3 ms on 4 threads, 11.5 ms on 4 threads with 2
cached layers (Zig job-scheduled signing 56.1, 14.2 and 11.4 ms);
verification 0.042 ms. Bindings that sign more than once with a key should
use a signer.

## wasm32

`fastslhdsa.wasm` (wasm32-freestanding, single-threaded, portable code path)
exports `memory`, every ABI function, and `fastslhdsa_wasm_heap_base()`:
the first byte of linear memory the module never uses. A JavaScript wrapper
owns everything from there up (bump-allocate, `memory.grow` when needed),
copies inputs in and outputs out. It must provide one import:
`fastslhdsa.random_fill(ptr, len) -> i32` that fills `len` bytes at `ptr` from
`crypto.getRandomValues` (at most 65536 bytes per call) and returns 0, or
nonzero on failure. `size_t` is 32-bit there.
