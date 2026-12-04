# Vendored specification

The files in this directory are the FIPS 205, FIPS 180-4 and FIPS 202
transcriptions of rust-pq (https://github.com/danrobinson/rust-pq), copied
from its `lean/Spec/` at commit 456f18534a42e640d5fbaac691557e3d33ecbcb3
(the last commit touching them: 634c0d28369b). rust-pq is dual-licensed
MIT / Apache-2.0; this copy is used under the MIT license, whose text is in
LICENSE-MIT (Copyright (c) 2026 rust-pq contributors). LICENSE-APACHE is kept
alongside for reference.

| File | Upstream | Changes |
| --- | --- | --- |
| Sha256.lean | lean/Spec/Sha256.lean | none |
| Sha512.lean | lean/Spec/Sha512.lean | none |
| Shake256.lean | lean/Spec/Shake256.lean | none |
| Keys.lean | lean/Spec/Keys.lean | none |
| SlhDsa.lean | lean/Spec/SlhDsa.lean | one added line, `import SpecExt.FastHash`, so that compiled code uses the proven-equal fast hash functions (no definition changes) |
| Correctness.lean | lean/Spec/Correctness.lean | Mathlib imports removed; four proof steps rewritten with core Lean (`xor_one_eq` from `Nat.xor_div_two`/`Nat.xor_mod_two_eq_one`, `ring` replaced by `grind`, explicit `Nat.le_refl` where Mathlib's `rw` closed `a ≤ a`); statements unchanged |

`formal/check` verifies these files against the recorded upstream SHA-256
digests below after undoing the listed changes, so any other edit fails.

| File | SHA-256 of the upstream file |
| --- | --- |
| Sha256.lean | 1d9461421388a88868fe247a78671fec8ae2a0bceba406a8a89dbae50393dd67 |
| Sha512.lean | 67fb39e039c6b88fb7539b0953e3eb464dc7aa502611de36bd3ba0a82417286a |
| Shake256.lean | fff6af29d32bdad526c8e2c93ae69a44c700c863d9794969040d223cc621b015 |
| Keys.lean | db64c506fe7a1bdcac5b50a460c24c1721a24fe6832e74860abc476131672265 |
| SlhDsa.lean | 1a7d5083c64c828289c256270a97b849c910ad1671622b3379a730488f555fcc |
| Correctness.lean | a38da332f5f8c7ba922e86601dfaa19b405c743427fd4304d8d1fb17ce7c683d (after reversing Correctness.patch) |
