# Compared SLH-DSA implementations

`bench/compare` measures SLH-DSA-SHA2-128s keygen, sign and verify of
fastslhdsa and the implementations below with one method; results are in
`bench/results/compare-<platform>.json`.

- `fetch <dir>` clones every C, C++ and Rust repository below at its pinned commit.
- `build <dir>` builds fastslhdsa's C ABI static library from this checkout
  (`zig build lib -Doptimize=ReleaseFast`), each library, and one driver per
  library into `<dir>/bin`. Crates, the Go module, the Bouncy Castle jar
  (sha256-pinned) and PyCryptodome are pinned by version in the drivers.
- `run <dir> <output.json>` builds, then measures. Nothing builds while it measures.

Method: wall clock (CLOCK_MONOTONIC or the language's monotonic clock) around
each call; 32-byte message, empty context; hedged signing (fresh randomness per
signature) wherever the library offers it; one warm-up call of each operation
before timing (Bouncy Castle: 5 keygens and signs and 100 verifies, for the JIT).
Rounds are interleaved: each round runs every library once, in a fixed order,
and every library's samples from all rounds are pooled (median and minimum over
all). Per round: 5 keygens, 15 signatures, 200 verifications, for every library
(Bouncy Castle and PyCryptodome included), so 15, 45 and 600 samples over 3
rounds. Single-thread runs are pinned to one CPU with taskset (CPU 70 by
default); multi-thread signing runs as its own phase of 3 rounds pinned to 16
physical cores (CPUs 72-87 by default, no hyperthread siblings) and reports
signing only. Libraries whose thread count follows the CPUs they may use
(rust-pq parallel, conduition multithread) get 16 through taskset; fastslhdsa
and Fluhrer are told 16 threads. Each driver checks that its signature verifies
and that a flipped bit is rejected; a failing check stops the run. The results
record `uptime` before and after each session.

"Hardened" means signing checks its own work before it releases a signature, as
in [docs/HARDENING.md](../../docs/HARDENING.md): redundant computation of the
roots a WOTS+ key signs, a comparison with PK.root, and verification of the
finished signature. fastslhdsa signing is always hardened. Citations are
`file:line` in each checkout at the pinned commit.

| Library | Language | Repository | Version / commit | Build | Signing |
| --- | --- | --- | --- | --- | --- |
| fastslhdsa | Zig | this repository | `library_commit` in the results | `zig build lib -Doptimize=ReleaseFast`, runtime CPU dispatch; driver `c/fastslhdsa.c`: `fastslhdsa_sign`, and `fastslhdsa_signer_sign` on a signer with 2 cached layers at 1 and 16 threads (init untimed) | hedged; hardened (docs/HARDENING.md) |
| fastslhdsa without self-checks | Zig | this repository | `library_commit` in the results | explicit opt-in of the public API (`SlhDsa(p).Unhardened`, `Scheduled(c).Unhardened`; the C ABI's `*_unhardened` functions, `HARDENING=unhardened` in `c/fastslhdsa.c`): `zig build compare-unhardened -Doptimize=ReleaseFast`; driver `zig/unhardened.zig`: one-shot signing, and the Signer's scheduled signing with 2 cached layers at 1 and 16 threads, both without redundant roots or the final verification | hedged; not hardened, shown only to compare like for like with libraries that sign without a self-check |
| OpenSSL | C | https://github.com/openssl/openssl | 4.1.1, e6d19b7ea82019f3b12f1dc6c291e4d7bda36e39 | `./Configure no-shared no-tests linux-x86_64` (default -O3), EVP `EVP_PKEY_sign_message_init` | hedged; signs without a self-check: roots are only chained, the top root is not compared with PK.root and the signature is not verified (crypto/slh_dsa/slh_dsa.c:43-134, crypto/slh_dsa/slh_hypertree.c:32-98) |
| BoringSSL | C++ | https://boringssl.googlesource.com/boringssl (GitHub mirror google/boringssl) | 0.20261105.0, 3dc4b63808921e914a3fb1fa61869abc3938781b | CMake Release, `SLHDSA_SHA2_128S_sign` | hedged (RAND_bytes); signs without a self-check (crypto/fipsmodule/slhdsa/slhdsa.cc.inc:118-175, merkle.cc.inc:113-143); a one-time known-answer self-test is not a per-signature check (slhdsa.cc.inc:252-266) |
| wolfSSL | C | https://github.com/wolfSSL/wolfssl | 5.9.4-stable, 3c5eead44904df64e6a5a1f4ebdce377d35a849a | `./configure --enable-slhdsa=yes,sha2 --enable-intelasm --enable-static --disable-shared --enable-cryptonly`, `wc_SlhDsaKey_Sign` with a WC_RNG | hedged; signs without a self-check (wolfcrypt/src/wc_slhdsa.c:7306-7335, 4934-4992, 7714-7790); key checks exist only in keygen and `wc_SlhDsaKey_CheckKey` (7246-7257, 9217-9280) |
| Botan | C++ | https://github.com/randombit/botan | 3.14.1, 01af88c039fcfaedc418b1af4d6d3a139674e591 | `configure.py --minimized-build --disable-shared-library --enable-modules=slh_dsa_sha2,sha2_32_x86,sha2_32_avx2,ffi,system_rng` (default -O3), C FFI | randomized; signs without a self-check (src/lib/pubkey/sphincsplus/sphincsplus_common/sphincsplus.cpp:418-455, sp_hypertree.cpp:22-59) |
| liboqs | C | https://github.com/open-quantum-safe/liboqs | 0.16.0, 5a1a854b0dc9f2141bdc771c555ee60c37950183 | CMake Release, `OQS_DIST_BUILD=ON OQS_USE_OPENSSL=OFF`, `OQS_SIG_slh_dsa_pure_sha2_128s` | hedged; signs without a self-check (src/sig/slh_dsa/slh_dsa_c/slh_dsa.c:609-646, 287-313; the PK.root comparison at 341 is in verification) |
| PQClean clean / avx2 | C | https://github.com/PQClean/PQClean | 0586a824fc0d49df0b6b6e9179d8d15d06d0974f | `sphincs-sha2-128s-simple` (SPHINCS+ round 3.1, the cost structure of FIPS 205), its Makefiles, driver -O3 -mavx2 | randomized; signs without a self-check (crypto_sign/sphincs-sha2-128s-simple/clean/sign.c:93-148, avx2/sign.c:93-148) |
| SPHINCS+ ref / sha2-avx2 | C | https://github.com/sphincs/sphincsplus | 7ec789ace6874d875f4bb84cb61b81155398167e | `sphincs-sha2-128s` simple (round 3.1), ref -O3; sha2-avx2 -O3 -march=native -flto | randomized; signs without a self-check (ref/sign.c:95-150, sha2-avx2/sign.c:95-150) |
| slhdsa-c | C | https://github.com/slh-dsa/slhdsa-c | 2b111e076a3bf0b6041651cf8746acf5ade56cc7 | -O3 -fomit-frame-pointer, portable C | hedged (fresh addrnd); signs without a self-check (slh_dsa.c:610-647, 288-314) |
| rust-pq | Rust | https://github.com/danrobinson/rust-pq | slhdsa 0.2.0, 456f18534a42e640d5fbaac691557e3d33ecbcb3 | crate `rust/`, release, lto=fat, codegen-units=1, baseline x86-64 target (its SHA-2 kernels dispatch at run time; see the note below the table); features `platform-sha2` (one thread) and `parallel` (pool of available_parallelism threads, set by taskset); top-tree cache via `keygen_with_cache` + `sign_cached` (cache build untimed) | hedged; signs without a self-check in the plain, parallel and cached paths (rust/src/slh.rs:59-78, rust/src/ht.rs:10-40, rust/src/slh/parallel.rs:220-236, rust/src/cache.rs:2120-2168); the cache's top root is compared with PK.root once when it is built (rust/src/cache.rs:1804-1821) |
| RustCrypto slh-dsa | Rust | https://github.com/RustCrypto/signatures (crates.io slh-dsa) | 0.2.0 | release, lto, codegen-units=1, `-C target-cpu=native`; `try_sign_with_context` with a fresh opt_rand | hedged; signs without a self-check (src/signing_key.rs:150-179, src/hypertree.rs:64-102) |
| fips205 | Rust | https://github.com/integritychain/fips205 (crates.io fips205) | 0.5.0 | release, lto, codegen-units=1, `-C target-cpu=native`; `try_sign(msg, ctx, hedged = true)` | hedged; signs without a self-check (src/slh.rs:149-236, src/hypertree.rs:13); loading a secret key from bytes recomputes PK.root (src/lib.rs:437-452), not done per signature |
| conduition slh-experiments | Rust | https://github.com/conduition/slh-experiments | 0.1.0, 94bc2f5a0ff611b83df32e77a6f14f1d9c81d8be | features `slh_dsa_sha2_128s,simd` (+ `multithread`), release opt-level 3, `-C target-cpu=native`; root-tree cache via `precompute_root_tree` (untimed); multithread spawns its own threads per layer, bounded by taskset | hedged (addrnd); signs without a self-check (src/template/slh.rs:72-168, src/template/hypertree.rs:27-103) |
| Fluhrer parallel-sphincsplus | C++ | https://github.com/sphincs/parallel-sphincsplus | e1f3b647773c7faf15947a12e8f0b21123a9a76e | its Makefile (`-O3 -march=native -flto`, AVX-512 SHA-256), `set_num_thread(1 or 16)` | randomized (getrandom random_function); signs without a self-check; the top root is not computed (sign.cpp:254-377, 517-519; the PK.root comparison is in verify.cpp:199) |
| CIRCL | Go | https://github.com/cloudflare/circl | v1.6.5, Go 1.27.4, `GOAMD64=v3 go build -trimpath` | `slhdsa.SignRandomized` | hedged; signs without a self-check (sign/slhdsa/internal.go:64-93, sign/slhdsa/hypertree.go:29-48) |
| Bouncy Castle Java | Java | https://github.com/bcgit/bc-java (Maven bcprov-jdk18on) | 1.87 (jar sha256 12d2d3dd82a9ec15e92ec7c7943ee64f6097c6dc12c07e984f1693b77565b9aa), OpenJDK 21.0.13 | low-level `SLHDSASigner` with `ParametersWithRandom` | hedged; signs without a self-check (org/bouncycastle/crypto/signers/slhdsa/SLHDSAEngine.java:511-554, HT.java:38-76; HT.java:23-36 documents that signing does not recompute PK.root) |
| PyCryptodome | Python | https://github.com/Legrandin/pycryptodome | 4.7.0 (PyPI wheel), Python 3.12.3 | `slhdsa.new(key).sign` (hedged by default); the algorithm steps run in Python, the tree hashing (node batches, chains) in its C extension `_slhdsa_shani` | hedged; signs without a self-check (lib/Crypto/PublicKey/_fips205.py:870-892, 699-738); importing a secret key recomputes PK.root (lib/Crypto/PublicKey/SLHDSA.py:261-267), not done per signature |

Not measured:

- AWS-LC (https://github.com/aws/aws-lc): no SLH-DSA implementation at v5.15.0
  (4378134b6206a0a0fa62f31367d0729ca0780e4c) or at main 5f092fe7125a8ed86468ea3e2c4d36178bd03395 (2026-12-04).

## Build notes

- rust-pq is built for the baseline x86-64 target, as `cargo add` gives it. Built with
  `-C target-cpu=native` on the Xeon 8488C it verified in 0.65 ms instead of 0.042 ms and
  signed in 53 ms instead of 30 ms; the profile shows the time in its SHA-NI
  compression, which matches the penalty Intel cores charge legacy-SSE instructions
  (SHA-NI has no VEX form) that run after AVX-512 code left the upper vector state
  dirty. The same native build on an AMD EPYC 9255 verified in 0.038 ms. The other Rust crates
  are faster with `-C target-cpu=native` on this machine and keep it.
- conduition's verification (about 0.31 ms here, 0.28 ms on an AMD EPYC 9255) is its
  own code's speed: it hashes with AVX2 8-way SHA-256 and has no SHA-NI or AVX-512
  path; a baseline-target build verifies in 0.39 ms.
