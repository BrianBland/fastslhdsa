# formal/

Lean 4 proofs and executable specification for fastslhdsa. What is proved,
model-checked or only tested, and the trusted base: [docs/FORMAL.md](../docs/FORMAL.md).

## Layout

- `Spec/`: FIPS 205 / FIPS 180-4 / FIPS 202 transcription and spec-level
  correctness, vendored from rust-pq (MIT; see Spec/VENDORED.md).
- `SpecExt/`: the twelve pre-hash functions and HashSLH-DSA, ACVP names, hex
  helpers, and `FastHash.lean`: faster compiled code for SHA-256, SHA-512 and
  SHAKE256 with `@[csimp]` proofs that it equals the specification.
- `Fastslhdsa/`: Lean models of the implementation's algorithms and their
  equivalence proofs against the specification.
- `Acvp.lean`: runs the executable specification on vectors/acvp.
- `Audit.lean`: `#print axioms` of every headline theorem.
- `check`: the gate (below).

## Toolchain

- Lean 4 `v4.36.0` (`lean-toolchain`: `leanprover/lean4:v4.36.0`), release
  asset https://github.com/leanprover/lean4/releases/download/v4.36.0/lean-4.36.0-linux.tar.zst,
  sha256 `2b7ab1ed8b92d2e6abfaf41344823b510064dbc9c0260cac73eb496ab2dea6eb`.
  Install with elan (`elan toolchain install leanprover/lean4:v4.36.0`, or let
  `lake` pick up `lean-toolchain`).
- No Lake dependencies: no Mathlib, no Aeneas (`lake-manifest.json` lists no
  packages). Core Lean only.

## Running

From the repository root, with elan or `lean`/`lake` v4.36.0 on PATH:

    formal/check                 # proofs, axiom audit, vendored digests, ACVP subset
    formal/check --proofs-only   # everything but the vectors
    formal/check --full          # every ACVP signing vector too (hours)

Measured: clean `lake build` 57 s on a shared 4-vCPU x86-64 machine under
heavy load (peak resident memory of all Lean processes about 1.1 GB), 7 s on
a 192-vCPU machine; the default `formal/check` (proofs plus 696 ACVP cases)
1,301 s on the 192-vCPU machine (at most 16 threads, --jobs to change);
`--proofs-only` under 2 minutes. Each step prints its elapsed time.

Related: `formal/gen-vectors` (vectors/formal), `formal/bmc/run` (CBMC on
the Zig C backend's output; needs zig and cbmc), and the oracle for the
deterministic simulation: `dst --ref formal/.lake/build/bin/oracle`. Inputs outside this directory:
`vectors/acvp/` (read only).
