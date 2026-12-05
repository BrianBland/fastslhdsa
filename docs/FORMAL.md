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

## 2. The Zig core

### 2.0 Route

rust-pq's central technique, extracting the implementation into Lean with
Aeneas and proving the extraction equal to the specification, has no Zig
counterpart: there is no Zig-to-Lean (or Zig-to-Coq) translator, and none
of the other options gives a sound translation today.

- (i) Mechanical translation. A translator from a Zig subset would have to
  be written and trusted. Zig's C backend (`zig build-obj -ofmt=c`) does emit
  C for the portable code (340 KB for the digest code with the panic handler
  redirected, 9 MB with the default one), but no maintained C-to-Lean
  pipeline exists to take it further. Not done.
- (ii) Bounded model checking of compiled code. Feasible for the
  fixed-size, loop-bounded code: CBMC on the C backend's output of the real
  Zig source. Done for the digest handling (2.3). SAW and Kani do not
  take Zig; SHA-NI and AVX intrinsics in the C output are
  inline assembly that CBMC cannot interpret, so the SIMD and SHA-NI
  compression kernels are not model-checked.
- (iii) Model-based differential testing with the Lean specification as the
  oracle. Done (2.4).

So the strongest practical route here is: a validated executable
specification (2.1); Lean models of every place where the implementation's
algorithm differs from the text of FIPS 205, proved equal to the
specification (2.2); CBMC tying the real code to the specification where it
is fixed-size (2.3); and the specification as a differential oracle for the
real code everywhere else (2.4). The gap that remains, and that rust-pq
closes with extraction, is between each Lean model and the Zig source it
models: that correspondence is by inspection and by testing, not by proof.

### 2.1 The executable specification

[formal/Spec](../formal/Spec) is rust-pq's transcription, vendored unchanged
except for one import line and the removal of Mathlib from the correctness
proofs ([VENDORED.md](../formal/Spec/VENDORED.md); `formal/check` verifies
the files against the upstream digests). [formal/SpecExt/PreHash.lean](../formal/SpecExt/PreHash.lean)
adds the eight pre-hash functions rust-pq lacks (SHA-224, SHA-384,
SHA-512/224, SHA-512/256, SHA3-224/256/384/512, SHAKE128 as a generic
Keccak sponge proved equal to the vendored SHAKE256 at its rate) and
HashSLH-DSA with all twelve.

The vendored specification computes over lists and Nat-backed bit vectors
and would need about 20 minutes per SHA2-128s signature.
[formal/SpecExt/FastHash.lean](../formal/SpecExt/FastHash.lean) gives SHA-256
(UInt32), SHA-512 (UInt64) and Keccak-f[1600]/SHAKE256 (UInt64 lanes)
formulations and proves each equal to the specification's function
(`@[csimp]` theorems `sha256_eq_fastU`, `sha512_eq_fast`, `shake256_eq_fast`,
`permute_eq_fast`): the compiler substitutes the fast code, the proofs see
only the specification. One SHA-2 hash call went from 410 µs to about 40 µs.

Validation, by running the compiled specification
([formal/Acvp.lean](../formal/Acvp.lean)) on the NIST ACVP-Server vectors in
vectors/acvp after FIPS 180-4/202 hash self-tests:

Every case of every parameter set passes: per set 42 sigVer, 10 keyGen and
52 sigGen cases (internal, pure and pre-hash with all twelve functions;
deterministic and hedged), 1,248 cases in all, on the compiled specification
(`acvp --jobs 8 SET` per set on the 192-vCPU machine: 42 s for SHA2-128f
up to 42 minutes for SHAKE-192s). The 11 hash self-tests (SHA-224/256/384/512,
SHA-512/224, SHA-512/256, SHA3-224/256/384/512, SHAKE128/256 against the
FIPS 180-4 and FIPS 202 examples) pass on every run. rust-pq's routine check
runs the verification vectors only; here signing and key generation are
fast enough to run them all.

Signing by the specification is also cross-checked on all twelve sets by the
differential simulation (2.4), where it matches the library byte for byte.

### 2.2 Models of the implementation, proved equal to the specification

Each model is a Lean transcription of the Zig code's algorithm (its loop
structure, masks, in-place updates, schedules), proved equal to the
specification for all inputs. No `sorry`; every theorem's axioms are within
`[propext, Classical.choice, Quot.sound]` ([formal/Audit.lean](../formal/Audit.lean)).

| Zig code | Model and theorem | Statement |
| --- | --- | --- |
| encoding.base2b (masked u64 total, `\|` for `+`) | Encoding.lean `zigBase2b_eq`, `zigFill_total_lt` | equals Algorithm 4 for every input and width b; the masked total stays below 2^(b+8), so u64 never wraps for b ≤ 24 |
| encoding.toByte, toInt | `zigToByte_eq`, `zigToInt_eq` | equal Algorithms 2 and 3 |
| Wots.chainLengths | `zigChainLengths_eq` | message digits and checksum digits equal Algorithm 7 lines 1-7 |
| splitDigest | `zigTreeIndex_eq`, `zigLeafIndex_eq` | idx_tree and idx_leaf masks equal Algorithm 19 lines 7-12 (including the 64-bit tree index) |
| Address.toBytes, toCompressed | Address.lean `toBytes_eq`, `toCompressed_eq` | the 32-byte ADRS for every u64 tree address; the 22-byte ADRSc for every field value |
| Hash.init midstate, engine.RoundsPrefix | Midstate.lean `sha256_midstate`, `sha512_midstate`, `F_midstate`, `H_midstate512`, `rounds_prefix` | continuing SHA-256/512 from the compressed PK.seed block equals hashing the whole input (F, PRF, H, T_l); the 64 rounds split at r ≤ 16 with the first r reading only the block's first r words |
| kernels/wots.zig runJobs (lane refill) | Lanes.lean `run_correct`, `progress`; Wots.lean `wots_sign_lanes`, `wots_ends_lanes` | for any number of lanes and any interleaving of advance / retire / skip / load steps (the kernel's lockstep schedule is one), every finished run leaves each chain equal to Algorithm 5; a non-final state always has a step; WOTS+ signing and public-key recovery on it equal Algorithms 7 and 8 |
| schedule.climb (in-place halving) | Tree.lean `halve_get`, `zigClimb_correct` | every parent is computed from the original row; the climb returns the subtree root and the sibling on every level, for any hash tree (XMSS and FORS instances) |
| subtree jobs + combine | `split_auth`, `xmss_split_auth`, `fors_split_auth` | for every subtree height s, the subtree job's path below s followed by combine's path above it is Algorithm 10's (XMSS) or Algorithm 16's (FORS) authentication path, and combine returns Algorithm 9's or 15's root |
| any job order, any thread interleaving | Jobs.lean `run_perm`, `writes_perm`, `two_phase` | jobs writing disjoint slots give the same memory in every order, and every permutation of all their writes does too; also with combine between the tree and WOTS+ phases |
| KeyCache signing | Cache.lean `cached_htSign_eq` | signing with a cache holding what the build computes (`Cache.Valid`: stored nodes are XMSS nodes, stored WOTS+ signatures sign the root below) equals Algorithm 12 for every message, index, number of cached layers and lowest stored height |
| hardened signing | Hardening.lean `signed_canonical`, `released_clean` | see 2.5 |

The verifier (SlhDsa(p).verify) has no model of its own: it is the
specification's Algorithm 20 structure built from the pieces above (digest
split, base_2^b, ADRS, midstate hashes, WOTS+ public-key recovery on the
lane machine, the authentication-path climb); the composition is by
inspection and is tested by the ACVP verification vectors, the
differential simulation (2.4, including structured corrupted signatures)
and vectors/formal.

Spec-level correctness from rust-pq, ported off Mathlib: `slh_complete`,
`slh_complete_internal` (a signature made with a well-formed key verifies),
`keygen_keyOk`, and the WOTS+, XMSS, FORS and hypertree lemmas.

### 2.3 Bounded model checking of the compiled code

[formal/bmc](../formal/bmc): the real `splitDigest`, `Fors.indices` and
`Wots.chainLengths` of the six SHA-2 parameter sets (the SHAKE sets share
the shapes) are compiled by the Zig C backend from the unmodified source
(ReleaseSafe, with every safety check routed to a failing assertion), and
CBMC checks them against a bit-level reading of FIPS 205 for every possible
input: every digest of m bytes, every md, every n-byte WOTS+ message.

Result (`JOBS=18 formal/bmc/run`, Zig 0.17.1, CBMC 5.95.1): all 18 harnesses
(split, indices, lengths × six shapes) VERIFICATION SUCCESSFUL with
`--bounds-check --pointer-check --signed-overflow-check
--unsigned-overflow-check --unwinding-assertions` (check_split_256f: 0 of
2,218 properties failed); about 10 s on a 192-vCPU machine. Mutated
harnesses (the checksum shifted by 3 instead of 4; a false bound on
idx_tree) fail, so the checks are not vacuous. This is the counterpart of
rust-pq's Kani/CBMC check of digest splitting and FORS base conversion, here
on the library's own code rather than a comparison with a peer.

What it covers: the C the Zig C backend emits for that code (portable
backend options, x86_64-linux), which is not the binary LLVM produces.

### 2.4 The specification as the differential oracle

[formal/Oracle.lean](../formal/Oracle.lean) answers the reference protocol of
tools/ref/driver.c, so the deterministic simulation takes FIPS 205 itself as
its reference instead of slhdsa-c:

    dst --specs FILE --report FILE --ref formal/.lake/build/bin/oracle --require-ref

Run on the twelve parameter sets × three specs (pure with a random
randomizer and contexts of up to 255 bytes; pre-hash, deterministic, with
each of the twelve pre-hash functions on one set; internal with
opt_rand = PK.seed), plus one SHA2-128s spec with 16 structured
verification probes (random, multi-bit, zeroed, layer-swapped,
FORS-tree-swapped, spliced and structure-uniform corruptions): 37 specs,
each comparing key generation, signature bytes and verification verdicts
of the library with the Lean specification, plus the simulation's own
invariants (determinism, tamper rejection, error paths): 0 violations
(per spec 8 s to 635 s, median 152 s, on the 192-vCPU machine; an earlier
partial run of 32 of them on the 4-vCPU machine agreed). The simulation
accepts verification probes only for SHA2-128s; probe specs for the other
sets are rejected as invalid and did not run.

This is model-based differential testing: it checks the real library
(every backend the machine selects: AVX-512 and SHA-NI here) against the
specification on the chosen inputs, not for all inputs.

### 2.5 Hardened signing under one fault

Hardening.lean models SlhDsa(p).sign's checks abstractly: R, the digest,
the FORS pass and its twin, each layer's XMSS pass and its twin (PK.root at
the top), R recomputed and the signature verified before release. A fault
replaces the whole output of any one pass by an arbitrary value (covering
any number of bit flips inside that pass) or forces the verifier's answer.

- `signed_canonical` (no hash assumption): whenever a signature is released,
  every message a WOTS+ key signed in it is the canonical one for the
  position used (the FORS public key of the digest's position, or the true
  root of the tree below). So no WOTS+ key signs two different messages,
  which is what hardening is for.
- `released_clean`: assuming at most one signature with the clean
  randomizer verifies (true unless verification itself meets a hash
  collision or second preimage; an assumption, not proved), the released
  signature is the fault-free one.

Not modelled: faults that persist in shared inputs (SK.seed, PK.seed) across
passes, instruction skips, faults in the comparisons, more than one fault.
The model's correspondence with slhdsa.zig is by inspection; dst/ injects
faults into the real code (docs/HARDENING.md).

### 2.6 Panic freedom

rust-pq gets absence of panics from its extraction's `Result` monad. Zig's
counterpart is ReleaseSafe: every bounds check, overflow, `unreachable` and
assertion is a checked panic, and the tests, the simulation and the
fuzzers run in it. Proved here: no safety check of the digest code fails for
any input (CBMC, 2.3), and the base_2^b total cannot overflow u64
(`zigFill_total_lt`). Not proved for the rest of the library.

## 3. The Solidity verifier

solidity/src holds SLHDSAReference.sol (FIPS 205 verification transcribed
algorithm by algorithm, for the six SHA-2 sets) and the optimised verifiers
(SLHDSACore.sol, inline assembly, one library per set).

- **Lean model of the reference verifier** ([formal/Fastslhdsa/Solidity.lean](../formal/Fastslhdsa/Solidity.lean)),
  proved equal to the specification where it departs from the text:
  `solBase2b_eq` (base_2^b with a uint256 total that `<<` truncates and is
  never masked: equal to Algorithm 4 for every input and b ≤ 248),
  `solCompress_eq` (compress() of the packed uint256 ADRS is ADRSc for every
  field that fits its word), `solFrame_eq` and `solVerify_eq` (the
  abi.encodePacked framing and the context check give Algorithm 24 for
  2n-byte public keys), `solHtVerify_eq` (layer 0 before the loop gives
  Algorithm 13). The rest of SLHDSAReference.sol is a line-by-line
  transcription of Algorithms 5, 8, 11, 17 and 20 whose correspondence with
  the Lean specification is by inspection. Assumed: the EVM sha256
  precompile is SHA-256; Sha512Reference.hash is SHA-512 (tested against
  FIPS 180-4 vectors by solidity/test/Sha512.t.sol); keccak256(node) ==
  keccak256(PK.root) stands for equality of two n-byte strings.
- **Differential tests with the Lean specification**
  ([solidity/test/FormalVectors.t.sol](../solidity/test/FormalVectors.t.sol)):
  every verification case of vectors/formal for the six SHA-2 sets through
  the reference and the optimised verifiers: 12 tests, all pass (35 or 53
  cases each, valid and edited signatures, pure, pre-hash with all twelve
  functions, internal). Part of `forge test` and so of `solidity/check`.
- **Symbolic tests** ([solidity/test/SymbolicLengths.t.sol](../solidity/test/SymbolicLengths.t.sol),
  run by `solidity/symbolic` with halmos 0.3.3): for every content of key,
  message, context, signature and digest and every pre-hash identifier, at
  the listed lengths (key 0/31/32/33/64, signature 0/7855/7856/7857 bytes,
  context 0/1/255/256/300, digest 0 to 65 bytes), both verifiers return
  false on a wrong key or signature length, a context over 255 bytes, an
  unknown pre-hash function or a wrong digest length, and never revert:
  4 checks, 1,869 paths, all pass; a mutated assertion yields
  counterexamples. These paths end before any hashing; symbolic execution of
  the full verification (thousands of hash calls whose outputs drive
  branches) is out of reach.
- Not done: a Lean model of the optimised assembly (SLHDSACore.sol); its
  agreement with the reference is tested (ACVP, vectors/formal, the existing
  fuzzed differential test), not proved. Memory safety of the assembly is
  checked only on the early-return paths above.

## 4. Bindings: conformance vectors

The bindings are thin wrappers over the C ABI; what has to hold is that each
binding's keygen, sign and verify are the C ABI functions with correctly
marshalled arguments. One language-neutral suite generated by the Lean
specification checks that end to end:
[vectors/formal](../vectors/formal) (format in its README), regenerated with
`formal/gen-vectors`. Each file holds key generation from seeds, signing
(pure with contexts of 0, 1, 17 and 255 bytes, pre-hash with all twelve
functions across the twelve files, internal; deterministic and hedged with
fixed randomness), the 256-byte context error, and verification of each
signature and of edited variants (bit flips, one byte short or long, other
public key, message or context, a 256-byte context). A binding consumes it
by loading every file and checking: keys from the seeds; deterministic
signature bytes (hedged bytes when its API takes randomness, otherwise
verification of its own hedged signature); every verification verdict; the
context error. Binding tests that consume it:

Each binding's test loads every file through its public API (keys from
seeds, signature bytes, every verdict, the context error):

| Binding | Test | Command |
| --- | --- | --- |
| Python | bindings/python/tests/test_formal.py | `python3 bindings/python/scripts/test_install.py --source . -- -k formal` |
| Ruby | bindings/ruby/test/formal_test.rb | `cd bindings/ruby && ruby -Ilib test/formal_test.rb` |
| Rust | bindings/rust/fastslhdsa/tests/formal.rs | `cd bindings/rust && cargo test --release --all-features --test formal` |
| Go | bindings/go/formal_test.go | `cd bindings/go && go generate && go test -run TestFormalVectors .` |
| Java / Kotlin | bindings/java/src/test/java/io/github/gakonst/fastslhdsa/FormalVectorsTest.java | `cd bindings/java && ./gradlew test --tests '*FormalVectorsTest'` |
| C# / .NET | bindings/dotnet/tests/FastSlhDsa.Tests/FormalTests.cs | `dotnet test bindings/dotnet/tests/FastSlhDsa.Tests --filter FormalTests` |
| Swift | bindings/swift/Tests/FastSLHDSATests/FormalTests.swift | `bindings/swift/scripts/build-native`, then `swift test --filter FormalTests` (see the binding's README) |
| Node.js / TypeScript | bindings/node/test/suite.mjs (native and WebAssembly backends) | `cd bindings/node && npm run build:native && node --test-name-pattern=formal test/native.test.mjs test/wasm.test.mjs` |

Common to all eight, as reported by their tests: key generation from the
seeds and deterministic signatures (pure and pre-hash) are compared byte
for byte; hedged cases are checked by verification, because the APIs draw
their own randomness; every pure and pre-hash verification verdict is
checked after the signature edit; internal-interface cases are skipped,
because the C ABI exposes only the external interface. A 256-byte context
makes verification raise the context error (docs/ABI.md treats it as a
caller error) instead of returning false; the tests require that.

The Solidity verifier consumes the same files (section 3). Each binding's
own README says how to run its test; the binding lanes own those
directories.

## 5. Tooling

- Lean 4 v4.36.0 via elan, pinned in [formal/lean-toolchain](../formal/lean-toolchain);
  no Lake dependencies (no Mathlib), so lake-manifest.json is empty and
  nothing is downloaded. Install and versions: [formal/README.md](../formal/README.md).
- `formal/check`: checks the vendored files against their upstream digests;
  fails on `sorry`, `admit`, `native_decide`, `bv_decide`, `implemented_by`,
  `extern`, `axiom`, `opaque` or `unsafe` anywhere in formal/; builds every
  proof and executable; requires every theorem listed in Audit.lean to
  depend on no axiom beyond `propext`, `Classical.choice`, `Quot.sound`;
  runs the ACVP vectors (all verification and key generation, one case per
  signing group; `--full` for all). `--proofs-only` skips the vectors.
- `formal/gen-vectors` regenerates vectors/formal.

Measured: clean `lake build` 57 s on the shared 4-vCPU machine (peak
resident memory of all Lean processes about 1.1 GB), 7 s on the 192-vCPU
machine; `formal/check --proofs-only` 46 to 99 s on the 4-vCPU machine
(load 4 to 30). The default `formal/check` (all 624 verification and key generation cases
and one case of each of the 72 signing groups, at most 16 threads) took
1,301 s on the 192-vCPU machine under load (the s-set key generations and
signatures dominate); every check passed: vendored digests, no forbidden
construct, build, 48 theorems audited, 696 ACVP cases. It also runs in the
release workflow's checks.

## 6. Claims and their status

| Claim | Method | Status |
| --- | --- | --- |
| The Lean specification computes FIPS 205 (SHA-2 and SHAKE, all 12 sets) | all 1,248 NIST ACVP vectors run on the compiled specification | tested |
| Signatures made with a well-formed key verify (all valid parameter sets) | Lean, spec level (rust-pq's proof, ported) | proved |
| The fast hash code the executables run equals the specification's SHA-256, SHA-512, Keccak-f, SHAKE256 | Lean `@[csimp]` theorems | proved |
| base_2^b, toByte, toInt, chain lengths, digest split of the Zig code equal FIPS 205 | Lean model of the Zig code | proved (model) |
| The same functions in the compiled Zig code, every input, no safety-check failure | CBMC on the C backend's output | model-checked (18 harnesses, every input) |
| ADRS and ADRSc layouts | Lean model of address.zig | proved (model) |
| PK.seed midstate and round prefix give the specified hashes | Lean | proved |
| Lane-refill chain kernel equals Algorithm 5 per chain, any interleaving, any lane count; no deadlock | Lean model of kernels/wots.zig | proved (model) |
| Subtree jobs + combine give the authentication path and root; any job order and any write interleaving give the same signature | Lean model of schedule.zig | proved (model) |
| Cached top layers equal recomputation | Lean model of cache.zig, assuming the cache holds what the build computes | proved (model, assumption stated) |
| Hardened signing never lets a WOTS+ key sign a non-canonical message under one fault | Lean, abstract pass model | proved (model) |
| Hardened signing releases only the fault-free signature under one fault | Lean, plus an assumption that one randomizer has one valid signature | proved under a stated hash assumption |
| SIMD (AVX2, AVX-512, SHA-NI, AArch64) compression kernels equal the portable code | multi-lane equality tests, KATs, simulation | tested |
| The real library equals the specification end to end | DST with the Lean specification as reference (all 12 sets, all modes) | tested |
| Panic freedom of the whole library | ReleaseSafe checks in tests, simulation, fuzzing | tested (proved only for the digest code) |
| Solidity reference verifier's departures (uint256 base_2^b, packed ADRS, framing, hypertree loop) | Lean model of SLHDSAReference.sol | proved (model; sha256 precompile, Sha512Reference and keccak256 equality assumed) |
| Solidity verifiers agree with the specification | Foundry test on vectors/formal (reference and optimised, 6 sets) | tested (12 tests pass) |
| Solidity verifiers reject malformed lengths, contexts, pre-hash inputs without reverting | halmos symbolic execution | symbolically checked at the listed lengths (4 checks pass) |
| Bindings call the C ABI with correctly marshalled arguments | conformance vectors from the Lean specification | tested where a binding consumes them (section 4) |
| Constant time, side channels | none | open |
| Thread-pool synchronisation (each job once, phase barrier) | run-time assertions, simulation | tested |
| The Lean models correspond to the Zig source | inspection, tests, oracle | open (no extraction for Zig) |


## 7. Trusted base and what is not proven

- The specification is the standard: formal/Spec is a hand transcription
  (rust-pq's), checked against the NIST vectors, not proved against the
  PDF. The eight added pre-hash functions are checked against FIPS 180-4/202
  examples and the ACVP pre-hash vectors.
- The Lean kernel; for the executables also the Lean compiler (the fast
  hash functions are proved equal, the compiled code is trusted).
- The models and the Zig source: every Lean model in Fastslhdsa/ is a
  hand transcription of the Zig algorithm; the correspondence is by
  inspection, by the tests and by the differential oracle, not by proof.
  This is the main difference from rust-pq, whose proofs are about a
  machine translation of the Rust code.
- The Zig compiler, LLVM and the CPU. CBMC's results are about the C the
  Zig C backend emits for the portable code, not about the LLVM-compiled
  binary or the SIMD, SHA-NI and AArch64 kernels; those are tested against
  the portable path, not proved.
- Cache.Valid: that KeyCache.build stores what it should is an assumption of
  the cache theorem (the build checks its own output at run time).
- The hardening theorem's model of faults (2.5) and its uniqueness
  assumption.
- Not covered at all: constant time and side channels (rust-pq's
  source-level leakage proofs have no counterpart here), security reductions,
  thread-pool synchronisation (that each job runs once and phases are
  separated is asserted at run time), wiping, entropy, the C ABI and bindings
  beyond conformance testing.
