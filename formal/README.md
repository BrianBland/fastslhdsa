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

Measured on a shared 4-vCPU x86-64 box under heavy load: clean `lake build`
57 s, peak resident memory of all Lean processes about 1.1 GB. The vector
run's time is reported by the check itself. Inputs outside this directory:
`vectors/acvp/` (read only).
