# Formal verification

This document describes how fastslhdsa is checked against FIPS 205 with
machine-checked proofs, and exactly where the proofs stop. The approach
follows [rust-pq](https://github.com/danrobinson/rust-pq) by Dan Robinson
and contributors, a Rust SLH-DSA implementation whose Lean 4 proofs connect
the Rust code to a Lean transcription of FIPS 205. Section 1 is an inventory
of rust-pq's techniques; the rest says which of them apply here, how, and
with what result. The Lean project is in [formal/](../formal); its FIPS 205
specification is rust-pq's, vendored under its MIT license
([formal/Spec/VENDORED.md](../formal/Spec/VENDORED.md)).

## 1. The techniques of rust-pq

Studied at rust-pq commit 456f18534a42 (2026-12-03), Lean 4 v4.36.0.

### 1.1 The specification

- **An executable transcription of FIPS 205 in Lean 4** (`lean/Spec/SlhDsa.lean`,
  450 lines). Byte strings are `List (BitVec 8)`, integers are `Nat`, loops of
  the standard are folds over `List.range`, and signatures are flat byte strings
  laid out as in the standard. Every algorithm takes the parameter set (one row
  of Table 2 and the hash family) as its first argument; `Params.Valid` states
  the bounds the implementation relies on and is proved for each of the twelve
  sets by `decide`.
- **ADRS** is a structure of six natural-number fields (layer, tree, type,
  three words) with `setTypeAndClear`, its 32-byte encoding with `toByte`, and
  the 22-byte SHA-2 compression ADRSc defined literally as
  `b[3] ‖ b[8:16] ‖ b[19] ‖ b[20:32]` of the full encoding.
- **Hash functions are concrete, not abstract**: SHA-256, SHA-512 (FIPS 180-4),
  HMAC (FIPS 198-1), MGF1 (RFC 8017) and SHAKE256 (FIPS 202, Keccak-f[1600] on
  an array of 25 lanes) are transcribed in core Lean, and F, H, T_l, PRF,
  PRF_msg and H_msg are the formulas of FIPS 205 §11 over them. Functional
  proofs never assume a property of a hash function; the security proofs
  state their hash assumptions as explicit advantage terms.
- **Pre-hash** (Algorithms 23, 25) with four of the twelve approved functions
  (SHA-256, SHA-512, SHAKE128, SHAKE256) and their DER object identifiers.
- **The specification is validated by running it**: `lake build spectest`
  compiles the specification and runs it on the NIST ACVP-Server vectors of all
  twelve sets after hash self-tests (FIPS 180-4/202 examples) and Table 2 size
  checks. The routine check runs every verification case; key generation and
  signing are slow (lists of bytes, Nat-backed words) and run only in
  `scripts/check.sh full`.
- **Spec-level correctness** (`lean/Spec/Correctness.lean`): for every valid
  parameter set, signatures made with a well-formed key verify (WOTS+, XMSS,
  FORS, hypertree, SLH-DSA, pure and pre-hash), and key generation produces
  well-formed keys. Uses Mathlib for a few Nat lemmas and `ring`.

### 1.2 Bringing the Rust code into Lean

- **Aeneas extraction**: the core crate is written in the safe-Rust subset that
  Charon and Aeneas translate (no `unsafe` apart from feature-gated intrinsic
  wrappers, fixed-size arrays, a const-generic `n` with the rest of the
  parameter set at run time). `scripts/extract.sh` regenerates
  `lean/Slhdsa/Funs.lean` and `Types.lean` from the current source; they are
  never edited. Rust functions become Lean functions in a `Result` monad in
  which panics, arithmetic overflow, out-of-bounds indexing and divergence are
  explicit failures.
- **Refinement proofs**: one proof file per layer (hash, WOTS+, XMSS, FORS,
  hypertree, SLH-DSA, API) proves each extracted function returns `ok` with
  the specification's bytes. Headline theorems per parameter set:
  `keygen_correct`, `sign_internal_correct`, `verify_internal_correct`,
  `sign_correct`, `verify_correct`, `sha256_correct`, `sha512_correct`, then
  API, encoding (PKCS#8/SPKI) and adapter theorems, and sign-then-verify
  completeness at the API. The only hypothesis is `Room`: the message plus a
  fixed slack fits in `usize` and in SHA-2's length field.
- **Panic freedom is part of each theorem**: since the extraction models every
  panic, overflow and out-of-bounds index as a failure, "returns `ok`" proves
  no panic, no overflow, no out-of-bounds index and termination, under `Room`.
- **Hardware intrinsics are modelled, not extracted**: the `hw-sha2` build's
  intrinsic wrappers (Arm SHA-256/SHA-512 instructions) are Lean definitions
  transcribed from the Arm ARM pseudocode, and the kernels calling them are
  extracted and proved against FIPS 180-4 compression for every answer of the
  feature tests. The model is tested against 2,961 recorded processor outputs.
  Later work adds x86 SHA-NI, AVX2 and AVX-512 instruction models (16-lane and
  8-lane SHA-256/SHA-512 kernels, lane refill and retirement orders), symbolic
  replay of LLVM IR and release assembly, and Kani/CBMC harnesses (the digest
  split and FORS base conversion of every possible digest, compared with
  RustCrypto).
- **Parallel and cached signing** are proved on Lean models of the job queue:
  every completed worker schedule publishes the FIPS signature, under per-job
  value and single-assignment publication contracts; queue drain and progress
  under fairness assumptions; RC11 litmus tests (herd7) and Miri for the pool;
  "symbolic replay" scripts run the production planner over symbolic bytes.
- **Binary-level checks** for a recorded Apple arm64 executable: symbolic
  execution of the linked code from public entry points with contracts for
  callees, composed into keygen-sign-verify session theorems.
- **Source binding**: check scripts re-extract or re-compile the current source
  and check that each theorem applies to the fresh translation, so a proof
  cannot silently refer to stale code.

### 1.3 Other properties

- **Constant time at source level** (`lean/Ct`): a leakage-instrumented copy of
  the extracted program (generated by a script that checks it is otherwise
  identical) records branch decisions, indices, lengths and division operands;
  relational proofs show key generation leaks nothing and signing leaks only
  what a simulator computes from public data. Binary-level evidence (emulator
  traces, dudect timing, disassembly) is collected separately and labelled
  evidence, not proof.
- **Security reductions** (`security/`, `quantum/`): EUF-CMA and SUF-CMA bounds
  for the modelled byte API in terms of explicit primitive advantages (VCVio,
  following Hülsing–Kudinov), random-oracle and ideal-compression bounds, and a
  quantum adaptation.

### 1.4 Keeping proofs honest

- `scripts/check.sh` rebuilds everything, re-extracts, and fails if the
  extraction contains `axiom`, `opaque` or `sorry`; if any Lean source contains
  `sorry`, `admit`, `native_decide` or `bv_decide` (the last two trust the
  compiler through `Lean.ofReduceBool`); or if any headline theorem's
  `#print axioms` is not exactly `[propext, Classical.choice, Quot.sound]`.
- Toolchains are pinned: `lean-toolchain` (v4.36.0), `lake-manifest.json`
  (Mathlib and Aeneas revisions), Aeneas and Charon built locally.
- The README states the trusted base: the transcription of FIPS 205 (checked
  against NIST vectors, not proved against the PDF), Charon/Aeneas/rustc, the
  Lean kernel, instruction models, feature detection, OS entropy, wiping and
  faults ("nothing is proved about a disturbed computation").

### 1.5 Differential and model-based testing

- NIST ACVP vectors for all twelve sets (Rust tests and the Lean spec).
- Byte-for-byte comparison with RustCrypto's `slh-dsa` (keys, hedged and
  deterministic signatures with contexts, encodings) and a call-for-call
  comparison of the adapter (1,056 results).
- Wiping checks that search stack and freed heap for secrets.
