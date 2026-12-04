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
