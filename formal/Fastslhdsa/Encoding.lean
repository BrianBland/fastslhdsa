import Spec.SlhDsa

/-!
# Byte-string conversions as src/slhdsa/encoding.zig computes them

Models of encoding.base2b, encoding.toByte and encoding.toInt (machine
integers as Nat, with the masks and shifts of the Zig code), of
Wots.chainLengths (src/slhdsa/wots.zig) and of splitDigest
(src/slhdsa/slhdsa.zig), each proved equal to the specification for every
input.

The Zig base_2^b differs from FIPS 205 Algorithm 4: it keeps only the
unconsumed low bits of total (total &= 2^bits - 1) so that total fits in a
u64, and it combines bytes with | instead of +. zigBase2b_eq proves this is
the same function for every byte string and every width b. zigBase2b_total_lt
shows the masked total stays below 2^(b+7), so for b ≤ 24 no u64 operation of
the Zig code wraps.
-/

namespace Fastslhdsa
open Spec

/-! ## Arithmetic lemmas -/

theorem shift_or_byte (t y : Nat) (hy : y < 256) : (t <<< 8) ||| y = t * 256 + y := by
  rw [← Nat.shiftLeft_add_eq_or_of_lt (by simpa using hy), Nat.shiftLeft_eq]

theorem fill_mod (T bits y : Nat) (hy : y < 256) :
    (T % 2 ^ bits) * 256 + y = (T <<< 8 + y) % 2 ^ (bits + 8) := by
  have hpos : 0 < 2 ^ bits := Nat.two_pow_pos _
  obtain ⟨q, r, hr, rfl⟩ : ∃ q r, r < 2 ^ bits ∧ T = 2 ^ bits * q + r :=
    ⟨T / 2 ^ bits, T % 2 ^ bits, Nat.mod_lt _ hpos, (Nat.div_add_mod T _).symm⟩
  have h8 : 2 ^ (bits + 8) = 2 ^ bits * 256 := by rw [Nat.pow_add]
  have hs : (2 ^ bits * q + r) <<< 8 = 2 ^ bits * q * 256 + r * 256 := by
    rw [Nat.shiftLeft_eq]; simp only [Nat.add_mul]
  rw [Nat.mul_add_mod, Nat.mod_eq_of_lt hr, hs, h8]
  have hsplit : 2 ^ bits * q * 256 + r * 256 + y = (r * 256 + y) + 2 ^ bits * 256 * q := by
    rw [Nat.mul_right_comm]; omega
  rw [hsplit, Nat.add_mul_mod_self_left, Nat.mod_eq_of_lt]
  have : r * 256 + 256 ≤ 2 ^ bits * 256 := by
    rw [← Nat.succ_mul]; exact Nat.mul_le_mul_right _ hr
  omega

theorem extract_mod (T k b : Nat) : ((T % 2 ^ (k + b)) >>> k) % 2 ^ b = (T >>> k) % 2 ^ b := by
  rw [Nat.shiftRight_eq_div_pow, Nat.shiftRight_eq_div_pow, Nat.pow_add, Nat.mod_mul_right_div_self,
    Nat.mod_mod]

theorem rest_mod (T k b : Nat) : (T % 2 ^ (k + b)) % 2 ^ k = T % 2 ^ k :=
  Nat.mod_mod_of_dvd _ (Nat.pow_dvd_pow 2 (Nat.le_add_right k b))

theorem byte_lt (x : Byte) : x.toNat < 256 := x.isLt

/-! ## base_2^b -/

/-- The inner loop of encoding.base2b: read bytes until at least b bits are held. -/
def zigFill (x : Bytes) (b inp bits total : Nat) : Nat × Nat × Nat :=
  if bits < b then zigFill x b (inp + 1) (bits + 8) ((total <<< 8) ||| x[inp]!.toNat)
  else (inp, bits, total)
termination_by b - bits

/-- encoding.base2b with out digits still to produce: extract the top b of the
held bits, then keep only the bits below them. -/
def zigGo (x : Bytes) (b : Nat) : Nat → Nat → Nat → Nat → List Nat
  | 0, _, _, _ => []
  | out + 1, inp, bits, total =>
    let (inp, bits, total) := zigFill x b inp bits total
    let bits := bits - b
    ((total >>> bits) &&& (2 ^ b - 1)) :: zigGo x b out inp bits (total &&& (2 ^ bits - 1))

def zigBase2b (x : Bytes) (b outLen : Nat) : List Nat := zigGo x b outLen 0 0 0

theorem zigFill_spec (x : Bytes) (b inp bits T : Nat) :
    zigFill x b inp bits (T % 2 ^ bits) =
      ((base2bFill x b inp bits T).1, (base2bFill x b inp bits T).2.1,
        (base2bFill x b inp bits T).2.2 % 2 ^ (base2bFill x b inp bits T).2.1) := by
  fun_induction base2bFill x b inp bits T with
  | case1 inp bits total hlt ih =>
    rw [zigFill, if_pos hlt, shift_or_byte _ _ (byte_lt _), fill_mod _ _ _ (byte_lt _)]
    exact ih
  | case2 inp bits total hge =>
    rw [zigFill, if_neg hge]

theorem base2bFill_bits_ge (x : Bytes) (b inp bits T : Nat) : b ≤ (base2bFill x b inp bits T).2.1 := by
  fun_induction base2bFill x b inp bits T with
  | case1 => assumption
  | case2 inp bits total hge => simp only; omega

theorem zigGo_spec (x : Bytes) (b out : Nat) :
    ∀ inp bits T, zigGo x b out inp bits (T % 2 ^ bits) = base2bGo x b out inp bits T := by
  induction out with
  | zero => intro _ _ _; rfl
  | succ out ih =>
    intro inp bits T
    simp only [zigGo, base2bGo, zigFill_spec]
    have hge := base2bFill_bits_ge x b inp bits T
    generalize base2bFill x b inp bits T = r at hge ⊢
    obtain ⟨i', bt', T'⟩ := r
    simp only at hge ⊢
    obtain ⟨c, rfl⟩ : ∃ c, bt' = c + b := ⟨bt' - b, by omega⟩
    rw [Nat.and_two_pow_sub_one_eq_mod, Nat.and_two_pow_sub_one_eq_mod, Nat.add_sub_cancel,
      extract_mod, rest_mod, ih]

/-- The Zig base_2^b is FIPS 205 Algorithm 4, for every input and width. -/
theorem zigBase2b_eq (x : Bytes) (b outLen : Nat) : zigBase2b x b outLen = base2b x b outLen := by
  have := zigGo_spec x b outLen 0 0 0
  simpa [zigBase2b, base2b] using this

/-- The masked total never reaches 2^(b+8): u64 holds it for b ≤ 24 (the
Zig code asserts b ≤ 24; FIPS 205 uses b ≤ 14). -/
theorem zigFill_total_lt (x : Bytes) (b inp bits total : Nat) (ht : total < 2 ^ bits)
    (hbits : bits < b + 8) :
    (zigFill x b inp bits total).2.2 < 2 ^ (zigFill x b inp bits total).2.1 ∧
      (zigFill x b inp bits total).2.1 < b + 8 := by
  induction h : b - bits using Nat.strongRecOn generalizing inp bits total with
  | _ k ih =>
    rw [zigFill]
    split
    · rename_i hlt
      apply ih (b - (bits + 8)) (by omega) (inp + 1) (bits + 8) _ _ (by omega) rfl
      rw [shift_or_byte _ _ (byte_lt _), Nat.pow_add]
      have := byte_lt x[inp]!
      have : total * 256 + 256 ≤ 2 ^ bits * 256 := by
        rw [← Nat.succ_mul]; exact Nat.mul_le_mul_right _ ht
      show total * 256 + x[inp]!.toNat < 2 ^ bits * 256
      omega
    · exact ⟨ht, hbits⟩

/-! ## toByte, toInt -/

/-- encoding.toByte: write the low byte at the end, shift right by 8, repeat. -/
def zigToByteLoop : Nat → Nat → Bytes → Bytes
  | 0, _, acc => acc
  | i + 1, rest, acc => zigToByteLoop i (rest >>> 8) (BitVec.ofNat 8 rest :: acc)

def zigToByte (x k : Nat) : Bytes := zigToByteLoop k x []

theorem toByte_succ (x k : Nat) : toByte x (k + 1) = toByte (x >>> 8) k ++ [BitVec.ofNat 8 x] := by
  simp only [toByte, List.range_succ, List.map_append, List.map_cons, List.map_nil]
  congr 1
  · apply List.map_congr_left
    intro i hi
    rw [List.mem_range] at hi
    rw [← Nat.shiftRight_add]
    congr 2
    omega
  · simp

theorem zigToByteLoop_eq (k : Nat) : ∀ x acc, zigToByteLoop k x acc = toByte x k ++ acc := by
  induction k with
  | zero => intro x acc; simp [zigToByteLoop, toByte]
  | succ k ih =>
    intro x acc
    rw [zigToByteLoop, ih, toByte_succ]
    simp

theorem zigToByte_eq (x k : Nat) : zigToByte x k = toByte x k := by
  simp [zigToByte, zigToByteLoop_eq]

/-- encoding.toInt: total = (total << 8) | byte. -/
def zigToInt (x : Bytes) : Nat := x.foldl (fun t b => (t <<< 8) ||| b.toNat) 0

theorem zigToInt_eq (x : Bytes) : zigToInt x = toInt x := by
  simp only [zigToInt, toInt]
  congr 1
  funext t b
  rw [shift_or_byte _ _ (byte_lt _), Nat.mul_comm]

/-! ## WOTS+ chain lengths -/

/-- Wots.chainLengths (src/slhdsa/wots.zig). -/
def zigChainLengths (p : Params) (msg : Bytes) : List Nat :=
  let digits := zigBase2b msg p.lgw p.len1
  let checksum := digits.foldl (fun c d => c + (p.w - 1 - d)) 0
  let checksumBits := p.len2 * p.lgw
  let checksum := checksum <<< ((8 - checksumBits % 8) % 8)
  digits ++ zigBase2b (zigToByte checksum ((checksumBits + 7) / 8)) p.lgw p.len2

theorem zigChainLengths_eq (p : Params) (msg : Bytes) : zigChainLengths p msg = wotsDigits p msg := by
  simp only [zigChainLengths, wotsDigits, zigBase2b_eq, zigToByte_eq]

/-! ## Splitting the message digest -/

/-- splitDigest (src/slhdsa/slhdsa.zig): toInt of each slice, masked. The tree
mask is all ones when the tree index has 64 bits, which is 2^64 - 1. -/
def zigTreeIndex (p : Params) (digest : Bytes) : Nat :=
  zigToInt ((digest.drop p.mdBytes).take p.treeBytes) &&& (2 ^ (p.h - p.hp) - 1)

def zigLeafIndex (p : Params) (digest : Bytes) : Nat :=
  zigToInt ((digest.drop (p.mdBytes + p.treeBytes)).take p.leafBytes) &&& (2 ^ p.hp - 1)

theorem h_div_d_eq (p : Params) (hv : p.Valid) : p.h / p.d = p.hp := by
  rw [hv.h_eq, Nat.mul_comm, Nat.mul_div_cancel _ (by have := hv.d_ge; omega)]

theorem zigTreeIndex_eq (p : Params) (hv : p.Valid) (digest : Bytes) :
    zigTreeIndex p digest = digestTree p digest := by
  simp only [zigTreeIndex, digestTree, zigToInt_eq, Nat.and_two_pow_sub_one_eq_mod, h_div_d_eq p hv]

theorem zigLeafIndex_eq (p : Params) (hv : p.Valid) (digest : Bytes) :
    zigLeafIndex p digest = digestLeaf p digest := by
  simp only [zigLeafIndex, digestLeaf, zigToInt_eq, Nat.and_two_pow_sub_one_eq_mod, h_div_d_eq p hv]

end Fastslhdsa
