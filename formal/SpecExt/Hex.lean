import Spec.Sha256

/-! Hexadecimal encoding and decoding of byte lists, for the executables. -/

namespace Spec.Hex

def digit? (c : Char) : Option Nat :=
  if c.isDigit then some (c.toNat - '0'.toNat)
  else
    let c := c.toLower
    if 'a' ≤ c && c ≤ 'f' then some (c.toNat - 'a'.toNat + 10) else none

/-- Decode a hexadecimal string; none on an odd length or a non-hex character. -/
def decode? (text : String) : Option Bytes :=
  let rec go : List Char → Array Byte → Option (Array Byte)
    | [], acc => some acc
    | [_], _ => none
    | a :: b :: rest, acc => do
      let hi ← digit? a
      let lo ← digit? b
      go rest (acc.push (BitVec.ofNat 8 (16 * hi + lo)))
  (go text.toList #[]).map Array.toList

def hexChar (d : Nat) : Char :=
  if d < 10 then Char.ofNat ('0'.toNat + d) else Char.ofNat ('a'.toNat + d - 10)

def encode (b : Bytes) : String := Id.run do
  let mut s := ""
  for x in b do
    s := (s.push (hexChar (x.toNat / 16))).push (hexChar (x.toNat % 16))
  return s

end Spec.Hex
