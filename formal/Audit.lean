import Spec
import SpecExt
import Fastslhdsa

/-! The axioms of every headline theorem. formal/check requires each to be
within [propext, Classical.choice, Quot.sound]. -/

-- Specification-level correctness (vendored from rust-pq, without Mathlib).
#print axioms Spec.slh_complete
#print axioms Spec.slh_complete_internal
#print axioms Spec.keygen_keyOk
#print axioms Spec.wots_correct
#print axioms Spec.xmss_correct
#print axioms Spec.fors_correct
#print axioms Spec.htVerify_htSign
-- The compiled specification's fast hash functions equal the specification's.
#print axioms Spec.SHA256.sha256_eq_fastU
#print axioms Spec.SHA256.compress_eq_compressU
#print axioms Spec.SHA512.sha512_eq_fast
#print axioms Spec.SHA512.compress_eq_compressU
#print axioms Spec.Keccak.permute_eq_fast
#print axioms Spec.shake256_eq_fast
#print axioms Spec.Keccak.sponge_shake256
-- Encodings (src/slhdsa/encoding.zig, wots.zig chainLengths, slhdsa.zig splitDigest).
#print axioms Fastslhdsa.zigBase2b_eq
#print axioms Fastslhdsa.zigFill_total_lt
#print axioms Fastslhdsa.zigToByte_eq
#print axioms Fastslhdsa.zigToInt_eq
#print axioms Fastslhdsa.zigChainLengths_eq
#print axioms Fastslhdsa.zigTreeIndex_eq
#print axioms Fastslhdsa.zigLeafIndex_eq
-- Addresses (src/slhdsa/address.zig).
#print axioms Fastslhdsa.toBytes_eq
#print axioms Fastslhdsa.toCompressed_eq
-- PK.seed midstate and round prefix (src/slhdsa/hash.zig, kernels/engine.zig).
#print axioms Fastslhdsa.SHA256.sha256_midstate
#print axioms Fastslhdsa.SHA512.sha512_midstate
#print axioms Fastslhdsa.SHA256.rounds_prefix
#print axioms Fastslhdsa.F_midstate
#print axioms Fastslhdsa.H_midstate512
-- Lane machine with refill (src/slhdsa/kernels/wots.zig).
#print axioms Fastslhdsa.Lanes.run_correct
#print axioms Fastslhdsa.Lanes.progress
#print axioms Fastslhdsa.wots_sign_lanes
#print axioms Fastslhdsa.wots_ends_lanes
-- Subtree jobs and combine (src/slhdsa/schedule.zig).
#print axioms Fastslhdsa.halve_get
#print axioms Fastslhdsa.zigClimb_correct
#print axioms Fastslhdsa.split_auth
#print axioms Fastslhdsa.xmss_split_auth
#print axioms Fastslhdsa.fors_split_auth
#print axioms Fastslhdsa.Jobs.run_perm
#print axioms Fastslhdsa.Jobs.two_phase
#print axioms Fastslhdsa.Jobs.writes_perm
-- Key cache (src/slhdsa/cache.zig).
#print axioms Fastslhdsa.cached_htSign_eq
-- Hardened signing under a single fault (docs/HARDENING.md).
#print axioms Fastslhdsa.Hardening.signed_canonical
#print axioms Fastslhdsa.Hardening.released_clean
-- Solidity reference verifier (solidity/src/SLHDSAReference.sol).
#print axioms Fastslhdsa.Solidity.solBase2b_eq
#print axioms Fastslhdsa.Solidity.solCompress_eq
#print axioms Fastslhdsa.Solidity.solFrame_eq
#print axioms Fastslhdsa.Solidity.solVerify_eq
#print axioms Fastslhdsa.Solidity.solHtVerify_eq
