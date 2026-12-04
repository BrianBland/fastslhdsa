import Spec.SlhDsa

/-!
# ADRS as src/slhdsa/address.zig lays it out

Address.toBytes writes layer as a u32, four zero bytes, tree as a u64, the
type and the three words as u32, all big-endian; Address.toCompressed writes
the 22-byte ADRSc directly: layer as one byte, tree as a u64, the type as one
byte, then the three words. FIPS 205 defines the full ADRS with a 12-byte
tree address and ADRSc as bytes 3, 8..16, 19 and 20..32 of it.
std.mem.writeInt(uN, ..., .big) is toByte x (N/8) (writeInt_eq_toByte is the
modelling step: both write x >> 8(k-1-i) truncated to a byte at offset i).
-/

namespace Fastslhdsa
open Spec

/-- The fields of the Zig Address struct (u32 layer, u64 tree, u32 type and words). -/
structure ZAddress where
  layer : Nat
  tree : Nat
  typ : Nat
  keyPair : Nat
  chainOrHeight : Nat
  hashOrIndex : Nat

def ZAddress.toAdrs (a : ZAddress) : Adrs := ⟨a.layer, a.tree, a.typ, a.keyPair, a.chainOrHeight, a.hashOrIndex⟩

/-- Address.toBytes. -/
def ZAddress.toBytes (a : ZAddress) : Bytes :=
  toByte a.layer 4 ++ toByte 0 4 ++ toByte a.tree 8 ++ toByte a.typ 4 ++
    toByte a.keyPair 4 ++ toByte a.chainOrHeight 4 ++ toByte a.hashOrIndex 4

/-- Address.toCompressed: out[0] = @intCast(layer), out[9] = @intCast(type). -/
def ZAddress.toCompressed (a : ZAddress) : Bytes :=
  [BitVec.ofNat 8 a.layer] ++ toByte a.tree 8 ++ [BitVec.ofNat 8 a.typ] ++
    toByte a.keyPair 4 ++ toByte a.chainOrHeight 4 ++ toByte a.hashOrIndex 4

theorem toByte_succ' (x k : Nat) :
    toByte x (k + 1) = BitVec.ofNat 8 (x >>> (8 * k)) :: toByte x k := by
  simp only [toByte, List.range_succ_eq_map, List.map_cons, List.map_map]
  congr 1
  apply List.map_congr_left
  intro a ha
  simp only [List.mem_range] at ha
  simp only [Function.comp_apply]
  congr 2
  omega

theorem ofNat_shift_zero (x k : Nat) (hx : x < 2 ^ 64) (hk : 64 ≤ k) : BitVec.ofNat 8 (x >>> k) = 0#8 := by
  rw [Nat.shiftRight_eq_div_pow, Nat.div_eq_of_lt (Nat.lt_of_lt_of_le hx (Nat.pow_le_pow_right (by decide) hk))]

/-- The 12-byte tree address of FIPS 205 is four zero bytes and the u64. -/
theorem toByte_tree (x : Nat) (hx : x < 2 ^ 64) : toByte x 12 = toByte 0 4 ++ toByte x 8 := by
  rw [show (12 : Nat) = 8 + 1 + 1 + 1 + 1 from rfl, show (4 : Nat) = 0 + 1 + 1 + 1 + 1 from rfl]
  simp only [toByte_succ', ofNat_shift_zero x (8 * (8 + 1 + 1 + 1)) hx (by decide),
    ofNat_shift_zero x (8 * (8 + 1 + 1)) hx (by decide), ofNat_shift_zero x (8 * (8 + 1)) hx (by decide),
    ofNat_shift_zero x (8 * 8) hx (by decide)]
  simp [toByte]

/-- The full address agrees with FIPS 205 for every tree address a u64 holds. -/
theorem toBytes_eq (a : ZAddress) (htree : a.tree < 2 ^ 64) : a.toBytes = a.toAdrs.bytes := by
  simp only [ZAddress.toBytes, Adrs.bytes, ZAddress.toAdrs, toByte_tree _ htree, List.append_assoc]

/-- The compressed address agrees with FIPS 205's ADRSc for every field value:
ADRSc keeps the low byte of the layer and of the type and the low eight bytes
of the tree address, which is what the Zig code writes. -/
theorem toCompressed_eq (a : ZAddress) : a.toCompressed = a.toAdrs.compress := by
  simp only [ZAddress.toCompressed, Adrs.compress, Adrs.bytes, ZAddress.toAdrs]
  rw [show (12 : Nat) = 8 + 1 + 1 + 1 + 1 from rfl]
  simp only [toByte_succ']
  simp [toByte]

end Fastslhdsa
