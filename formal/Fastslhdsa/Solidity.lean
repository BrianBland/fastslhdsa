import Fastslhdsa.Encoding
import Fastslhdsa.Address

/-!
# The Solidity reference verifier (solidity/src/SLHDSAReference.sol)

SLHDSAReference transcribes FIPS 205 verification for the six SHA-2 sets
almost line by line. Where it differs from the specification's text:

- base2b keeps total in a uint256: total << 8 truncates to 256 bits and
  total is never masked. solBase2b_eq: equal to Algorithm 4 for every input
  and every width b ≤ 248 (the truncated bits are never read).
- ADRS is one uint256 (layer in bits 224..255, tree 128..223, type 96..127,
  the three words below) and compress() packs uint8(layer), uint64(tree),
  uint8(type), uint96(words). solCompress_eq: equal to ADRSc for every
  field value that fits its word.
- verify frames M' with abi.encodePacked(uint8(0), uint8(|ctx|), ctx, M):
  solFrame_eq.
- htVerify treats layer 0 before its loop: solHtVerify_eq.

Assumed, not proved: the EVM's sha256 precompile is SHA-256,
Sha512Reference.hash is SHA-512 (tested against FIPS 180-4 vectors), and
keccak256(node) == keccak256(PK.root), which htVerify uses to compare two
n-byte strings, is equality (a keccak256 collision between two n-byte
strings would make it accept).
-/

namespace Fastslhdsa.Solidity
open Spec

/-! ## base_2^b with a uint256 total -/

/-- The inner while loop: total = (total << 8) + byte, in 256 bits. -/
def solFill (x : Bytes) (b inp bits total : Nat) : Nat × Nat × Nat :=
  if bits < b then solFill x b (inp + 1) (bits + 8) ((total <<< 8) % 2 ^ 256 + x[inp]!.toNat)
  else (inp, bits, total)
termination_by b - bits

def solGo (x : Bytes) (b : Nat) : Nat → Nat → Nat → Nat → List Nat
  | 0, _, _, _ => []
  | out + 1, inp, bits, total =>
    let (inp, bits, total) := solFill x b inp bits total
    let bits := bits - b
    ((total >>> bits) % 2 ^ b) :: solGo x b out inp bits total

def solBase2b (x : Bytes) (b outLen : Nat) : List Nat := solGo x b outLen 0 0 0

theorem shift_mod256 (T : Nat) : ((T % 2 ^ 256) <<< 8) % 2 ^ 256 = (T % 2 ^ 248) * 256 := by
  rw [Nat.shiftLeft_eq, show (2 : Nat) ^ 8 = 256 from rfl, show (2 : Nat) ^ 256 = 2 ^ 248 * 256 from rfl,
    Nat.mul_mod_mul_right, Nat.mod_mod_of_dvd _ (Nat.pow_dvd_pow 2 (by decide : 248 ≤ 256))]

theorem solFill_spec (x : Bytes) (b inp bits T : Nat) :
    solFill x b inp bits (T % 2 ^ 256) =
      ((base2bFill x b inp bits T).1, (base2bFill x b inp bits T).2.1,
        (base2bFill x b inp bits T).2.2 % 2 ^ 256) := by
  fun_induction base2bFill x b inp bits T with
  | case1 inp bits total hlt ih =>
    rw [solFill, if_pos hlt, shift_mod256]
    rw [show (2 : Nat) ^ 256 = 2 ^ (248 + 8) from rfl, ← fill_mod _ _ _ (byte_lt _)] at ih
    exact ih
  | case2 inp bits total hge =>
    rw [solFill, if_neg hge]

theorem base2bFill_bits_lt (x : Bytes) (b inp bits T : Nat) (h : bits < b + 8) :
    (base2bFill x b inp bits T).2.1 < b + 8 := by
  fun_induction base2bFill x b inp bits T with
  | case1 inp bits total hlt ih => exact ih (by omega)
  | case2 => simpa using h

theorem solGo_spec (x : Bytes) (b out : Nat) (hb : b ≤ 248) :
    ∀ inp bits T, bits < 8 → solGo x b out inp bits (T % 2 ^ 256) = base2bGo x b out inp bits T := by
  induction out with
  | zero => intro _ _ _ _; rfl
  | succ out ih =>
    intro inp bits T hbits
    simp only [solGo, base2bGo, solFill_spec]
    have hge := base2bFill_bits_ge x b inp bits T
    have hlt := base2bFill_bits_lt x b inp bits T (by omega)
    generalize base2bFill x b inp bits T = r at hge hlt ⊢
    obtain ⟨i', bt', T'⟩ := r
    simp only at hge hlt ⊢
    obtain ⟨c, rfl⟩ : ∃ c, bt' = c + b := ⟨bt' - b, by omega⟩
    rw [Nat.add_sub_cancel, ih i' c T' (by omega)]
    congr 1
    have h256 : (T' % 2 ^ 256) % 2 ^ (c + b) = T' % 2 ^ (c + b) :=
      Nat.mod_mod_of_dvd _ (Nat.pow_dvd_pow 2 (by omega))
    rw [← extract_mod (T' % 2 ^ 256), h256, extract_mod]

/-- The Solidity base_2^b is Algorithm 4 for every input and width b ≤ 248. -/
theorem solBase2b_eq (x : Bytes) (b outLen : Nat) (hb : b ≤ 248) :
    solBase2b x b outLen = base2b x b outLen := by
  have := solGo_spec x b outLen hb 0 0 0 (by decide)
  simpa [solBase2b, base2b] using this

/-! ## ADRS as a uint256 -/

/-- The packed word the setters build. The fields occupy disjoint bit ranges
(each below its width), so the Solidity code's | of shifted fields is this
sum. -/
def encode (a : Adrs) : Nat :=
  a.layer * 2 ^ 224 + a.tree * 2 ^ 128 + a.typ * 2 ^ 96 + a.keypair * 2 ^ 64 + a.word2 * 2 ^ 32 + a.word3

/-- compress(): uint8(adrs >> 224) ‖ uint64(adrs >> 128) ‖ uint8(adrs >> 96) ‖ uint96(adrs). -/
def solCompress (w : Nat) : Bytes :=
  [BitVec.ofNat 8 (w >>> 224)] ++ toByte ((w >>> 128) % 2 ^ 64) 8 ++ [BitVec.ofNat 8 (w >>> 96)] ++
    toByte (w % 2 ^ 96) 12

theorem ofNat8_congr (x y : Nat) (h : x % 256 = y % 256) : BitVec.ofNat 8 x = BitVec.ofNat 8 y := by
  apply BitVec.eq_of_toNat_eq
  simpa using h

theorem toByte4 (x : Nat) : toByte x 4 = [BitVec.ofNat 8 (x >>> 24), BitVec.ofNat 8 (x >>> 16), BitVec.ofNat 8 (x >>> 8), BitVec.ofNat 8 (x >>> 0)] := by
  simp [toByte, List.range_succ]

theorem toByte8 (x : Nat) : toByte x 8 = [BitVec.ofNat 8 (x >>> 56), BitVec.ofNat 8 (x >>> 48), BitVec.ofNat 8 (x >>> 40), BitVec.ofNat 8 (x >>> 32), BitVec.ofNat 8 (x >>> 24), BitVec.ofNat 8 (x >>> 16), BitVec.ofNat 8 (x >>> 8), BitVec.ofNat 8 (x >>> 0)] := by
  simp [toByte, List.range_succ]

theorem toByte12 (x : Nat) : toByte x 12 = [BitVec.ofNat 8 (x >>> 88), BitVec.ofNat 8 (x >>> 80), BitVec.ofNat 8 (x >>> 72), BitVec.ofNat 8 (x >>> 64), BitVec.ofNat 8 (x >>> 56), BitVec.ofNat 8 (x >>> 48), BitVec.ofNat 8 (x >>> 40), BitVec.ofNat 8 (x >>> 32), BitVec.ofNat 8 (x >>> 24), BitVec.ofNat 8 (x >>> 16), BitVec.ofNat 8 (x >>> 8), BitVec.ofNat 8 (x >>> 0)] := by
  simp [toByte, List.range_succ]

/-- compress() of the packed word is FIPS 205's ADRSc, for every field that
fits its word. -/
theorem solCompress_eq (a : Adrs) (ht : a.tree < 2 ^ 96) (hy : a.typ < 2 ^ 32)
    (hk : a.keypair < 2 ^ 32) (h2 : a.word2 < 2 ^ 32) (h3 : a.word3 < 2 ^ 32) :
    solCompress (encode a) = a.compress := by
  obtain ⟨layer, tree, typ, kp, w2, w3⟩ := a
  simp only at ht hy hk h2 h3
  simp only [solCompress, encode, Adrs.compress, Adrs.bytes, toByte4, toByte8, toByte12,
    List.cons_append, List.nil_append, List.getElem!_cons_succ, List.getElem!_cons_zero,
    List.drop_succ_cons, List.drop_zero, List.take_succ_cons, List.take_zero, List.cons.injEq, and_true]
  simp only [Nat.shiftRight_eq_div_pow, Nat.reducePow, Nat.div_one]
  refine ⟨?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_⟩ <;>
    apply ofNat8_congr <;> omega

/-! ## Framing and the hypertree loop -/

/-- abi.encodePacked(DOMAIN_PURE, uint8(context.length), context, message). -/
def solFrame (msg ctx : Bytes) : Bytes := [0#8, BitVec.ofNat 8 ctx.length] ++ ctx ++ msg

theorem solFrame_eq (msg ctx : Bytes) : solFrame msg ctx = withContext msg ctx := by
  simp [solFrame, withContext, toByte]

/-- verify(): a context over 255 bytes is rejected, else slh_verify_internal of
the framed message (the length checks of verifyInternal are those of
Algorithm 20, plus PK of 2n bytes). -/
def solVerify (p : Params) (pk msg ctx sig : Bytes) : Bool :=
  if ctx.length > 255 then false
  else if pk.length ≠ 2 * p.n then false
  else slhVerifyInternal p (solFrame msg ctx) sig pk

theorem solVerify_eq (p : Params) (pk msg ctx sig : Bytes) (hpk : pk.length = 2 * p.n) :
    solVerify p pk msg ctx sig = slhVerify p msg sig ctx pk := by
  simp only [solVerify, slhVerify, solFrame_eq, hpk, ne_eq, not_true_eq_false, if_false]

/-- htVerify(): layer 0 before the loop, then for j = 1 .. d - 1 the leaf
and tree indices are updated first. -/
def solHtVerify (p : Params) (msg sig pkSeed : Bytes) (idxTree idxLeaf : Nat) (pkRoot : Bytes) : Bool :=
  let xb := p.xmssSigBytes
  let node0 := xmssPkFromSig p idxLeaf ((sig.drop 0).take xb) msg pkSeed { Adrs.zero with tree := idxTree }
  let (node, _) := (List.range' 1 (p.d - 1)).foldl (fun (st : Bytes × Nat) j =>
      let (node, tree) := st
      let leaf := tree % 2 ^ p.hp
      let tree := tree >>> p.hp
      (xmssPkFromSig p leaf ((sig.drop (j * xb)).take xb) node pkSeed { Adrs.zero with layer := j, tree := tree },
        tree))
    (node0, idxTree)
  node == pkRoot

theorem foldl_range'_succ {β : Type} (f : β → Nat → β) (init : β) (s n : Nat) :
    (List.range' (s + 1) n).foldl f init = (List.range' s n).foldl (fun b j => f b (j + 1)) init := by
  induction n generalizing s init with
  | zero => rfl
  | succ n ih =>
    simp only [List.range'_succ, List.foldl_cons]
    exact ih _ _

theorem solHtVerify_eq (p : Params) (hd : 1 ≤ p.d) (msg sig pkSeed : Bytes) (t l : Nat) (root : Bytes) :
    solHtVerify p msg sig pkSeed t l root = htVerify p msg sig pkSeed t l root := by
  obtain ⟨e, he⟩ : ∃ e, p.d = e + 1 := ⟨p.d - 1, by omega⟩
  simp only [solHtVerify, htVerify, he, Nat.add_sub_cancel]
  rw [List.range_succ_eq_map, List.foldl_cons, List.foldl_map, foldl_range'_succ, List.range_eq_range']
  simp only [Nat.zero_mul, Adrs.zero]
  have key : ∀ (js : List Nat) (node : Bytes) (tree : Nat),
      (js.foldl (fun (st : Bytes × Nat × Nat) j =>
        (xmssPkFromSig p st.2.2 ((sig.drop ((j + 1) * p.xmssSigBytes)).take p.xmssSigBytes) st.1 pkSeed
          { layer := j + 1, tree := st.2.1, typ := 0, keypair := 0, word2 := 0, word3 := 0 },
         st.2.1 >>> p.hp, st.2.1 % 2 ^ p.hp)) (node, tree >>> p.hp, tree % 2 ^ p.hp)).1 =
      (js.foldl (fun (st : Bytes × Nat) j =>
        (xmssPkFromSig p (st.2 % 2 ^ p.hp) ((sig.drop ((j + 1) * p.xmssSigBytes)).take p.xmssSigBytes) st.1 pkSeed
          { layer := j + 1, tree := st.2 >>> p.hp, typ := 0, keypair := 0, word2 := 0, word3 := 0 },
         st.2 >>> p.hp)) (node, tree)).1 := by
    intro js
    induction js with
    | nil => intro _ _; rfl
    | cons j js ih =>
      intro node tree
      simp only [List.foldl_cons]
      exact ih _ _
  rw [← key]

end Fastslhdsa.Solidity
