import Spec.SlhDsa

/-!
# HashSLH-DSA with the twelve pre-hash functions of FIPS 205 §10.2.2

The vendored specification (Spec/) defines SHA-256, SHA-512 and SHAKE256.
This file adds, in the same style (lists of bytes, core Lean only):

- SHA-224, SHA-384, SHA-512/224 and SHA-512/256 (FIPS 180-4 §5.3.2, §5.3.4,
  §5.3.6): the SHA-256 or SHA-512 compression function from another initial
  hash value, truncated.
- SHA3-224/256/384/512 and SHAKE128 (FIPS 202 §6.1, §6.2): the Keccak sponge
  of Spec.Keccak at another rate and with another domain byte.
- FIPS 205 Algorithms 23 and 25 (hash_slh_sign, hash_slh_verify) with the
  DER object identifier of each function.
-/

namespace Spec

namespace SHA256

/-- FIPS 180-4 §5.3.2, the SHA-224 initial hash value. -/
def H0_224 : List Word := [
  0xc1059ed8#32, 0x367cd507#32, 0x3070dd17#32, 0xf70e5939#32,
  0xffc00b31#32, 0x68581511#32, 0x64f98fa7#32, 0xbefa4fa4#32]

/-- The SHA-256 iteration from initial hash value iv. -/
def hashFrom (iv : List Word) (m : Bytes) : Bytes :=
  let p := pad m
  let st := (List.range (p.length / 64)).foldl (fun st k => compress st (blockAt p k)) iv
  st.flatMap fun w => toByte w.toNat 4

theorem hashFrom_H0 (m : Bytes) : hashFrom H0 m = sha256 m := rfl

end SHA256

/-- SHA-224 (FIPS 180-4 §6.3). -/
def sha224 (m : Bytes) : Bytes := (SHA256.hashFrom SHA256.H0_224 m).take 28

namespace SHA512

/-- FIPS 180-4 §5.3.4, the SHA-384 initial hash value. -/
def H0_384 : List Word := [
  0xcbbb9d5dc1059ed8#64, 0x629a292a367cd507#64, 0x9159015a3070dd17#64, 0x152fecd8f70e5939#64,
  0x67332667ffc00b31#64, 0x8eb44a8768581511#64, 0xdb0c2e0d64f98fa7#64, 0x47b5481dbefa4fa4#64]

/-- FIPS 180-4 §5.3.6.1, the SHA-512/224 initial hash value. -/
def H0_512_224 : List Word := [
  0x8C3D37C819544DA2#64, 0x73E1996689DCD4D6#64, 0x1DFAB7AE32FF9C82#64, 0x679DD514582F9FCF#64,
  0x0F6D2B697BD44DA8#64, 0x77E36F7304C48942#64, 0x3F9D85A86A1D36C8#64, 0x1112E6AD91D692A1#64]

/-- FIPS 180-4 §5.3.6.2, the SHA-512/256 initial hash value. -/
def H0_512_256 : List Word := [
  0x22312194FC2BF72C#64, 0x9F555FA3C84C64C2#64, 0x2393B86B6F53B151#64, 0x963877195940EABD#64,
  0x96283EE2A88EFFE3#64, 0xBE5E1E2553863992#64, 0x2B0199FC2C85B8AA#64, 0x0EB72DDC81C52CA2#64]

/-- The SHA-512 iteration from initial hash value iv. -/
def hashFrom (iv : List Word) (m : Bytes) : Bytes :=
  let p := pad m
  let st := (List.range (p.length / 128)).foldl (fun st k => compress st (blockAt p k)) iv
  st.flatMap fun w => toByte w.toNat 8

theorem hashFrom_H0 (m : Bytes) : hashFrom H0 m = sha512 m := rfl

end SHA512

/-- SHA-384 (FIPS 180-4 §6.5). -/
def sha384 (m : Bytes) : Bytes := (SHA512.hashFrom SHA512.H0_384 m).take 48
/-- SHA-512/224 (FIPS 180-4 §6.7). -/
def sha512_224 (m : Bytes) : Bytes := (SHA512.hashFrom SHA512.H0_512_224 m).take 28
/-- SHA-512/256 (FIPS 180-4 §6.7). -/
def sha512_256 (m : Bytes) : Bytes := (SHA512.hashFrom SHA512.H0_512_256 m).take 32

namespace Keccak

/-- Absorb one byte at rate (in bytes), permuting after each full block. -/
def feedAt (rate : Nat) (s : State × Nat) (b : Byte) : State × Nat :=
  let lanes := xorByte s.1 s.2 b
  if s.2 + 1 = rate then (permute lanes, 0) else (lanes, s.2 + 1)

/-- The domain byte (with the first padding bit), the last padding bit at byte
rate - 1, then the permutation (FIPS 202 §5.1, §6.1, §6.2). -/
def finalizeAt (rate : Nat) (domain : Byte) (s : State × Nat) : State :=
  permute (xorByte (xorByte s.1 s.2 domain) (rate - 1) 0x80)

/-- Squeeze n bytes at a rate. -/
def squeezeAt (rate : Nat) (a : State) (pos : Nat) : Nat → Bytes
  | 0 => []
  | n + 1 =>
    let (block, atPos) := if pos = rate then (permute a, 0) else (a, pos)
    extractByte block atPos :: squeezeAt rate block (atPos + 1) n

/-- The sponge over Keccak-f[1600] with a rate in bytes and a domain byte. -/
def sponge (rate : Nat) (domain : Byte) (m : Bytes) (length : Nat) : Bytes :=
  squeezeAt rate (finalizeAt rate domain (m.foldl (feedAt rate) initial)) 0 length

theorem feedAt_136 : feedAt 136 = feed := rfl
theorem finalizeAt_136 : finalizeAt 136 0x1f = finalize := rfl

theorem squeezeAt_136 (a : State) (pos n : Nat) : squeezeAt 136 a pos n = squeeze a pos n := by
  induction n generalizing a pos with
  | zero => rfl
  | succ n ih => simp only [squeezeAt, squeeze, ih]

/-- The generic sponge at SHAKE256's rate and domain is the vendored SHAKE256. -/
theorem sponge_shake256 (m : Bytes) (length : Nat) :
    sponge 136 0x1f m length = shake256 m length := by
  simp only [sponge, shake256, feedAt_136, finalizeAt_136, squeezeAt_136]

end Keccak

/-- SHAKE128 (FIPS 202 §6.2): rate 168 bytes, domain bits 1111. -/
def shake128 (m : Bytes) (length : Nat) : Bytes := Keccak.sponge 168 0x1f m length
/-- SHA3-224 (FIPS 202 §6.1): rate 144 bytes, domain bits 01. -/
def sha3_224 (m : Bytes) : Bytes := Keccak.sponge 144 0x06 m 28
/-- SHA3-256: rate 136 bytes. -/
def sha3_256 (m : Bytes) : Bytes := Keccak.sponge 136 0x06 m 32
/-- SHA3-384: rate 104 bytes. -/
def sha3_384 (m : Bytes) : Bytes := Keccak.sponge 104 0x06 m 48
/-- SHA3-512: rate 72 bytes. -/
def sha3_512 (m : Bytes) : Bytes := Keccak.sponge 72 0x06 m 64

/-! ## FIPS 205 §10.2.2 and §10.3 -/

/-- The approved pre-hash functions (FIPS 205 §10.2.2). -/
inductive PreHash where
  | sha2_224 | sha2_256 | sha2_384 | sha2_512 | sha2_512_224 | sha2_512_256
  | sha3_224 | sha3_256 | sha3_384 | sha3_512 | shake128 | shake256
deriving Repr, DecidableEq

def PreHash.all : List PreHash :=
  [.sha2_224, .sha2_256, .sha2_384, .sha2_512, .sha2_512_224, .sha2_512_256,
   .sha3_224, .sha3_256, .sha3_384, .sha3_512, .shake128, .shake256]

/-- The last arc of the object identifier 2.16.840.1.101.3.4.2.x. -/
def PreHash.arc : PreHash → Nat
  | .sha2_256 => 1 | .sha2_384 => 2 | .sha2_512 => 3 | .sha2_224 => 4
  | .sha2_512_224 => 5 | .sha2_512_256 => 6 | .sha3_224 => 7 | .sha3_256 => 8
  | .sha3_384 => 9 | .sha3_512 => 10 | .shake128 => 11 | .shake256 => 12

/-- The DER encoding of the object identifier. -/
def PreHash.oid (ph : PreHash) : Bytes :=
  [0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, BitVec.ofNat 8 ph.arc]

/-- PH(M). SHAKE128 outputs 256 bits and SHAKE256 512 bits (FIPS 205 §10.2.2). -/
def PreHash.digest : PreHash → Bytes → Bytes
  | .sha2_224, m => Spec.sha224 m
  | .sha2_256, m => Spec.sha256 m
  | .sha2_384, m => Spec.sha384 m
  | .sha2_512, m => Spec.sha512 m
  | .sha2_512_224, m => Spec.sha512_224 m
  | .sha2_512_256, m => Spec.sha512_256 m
  | .sha3_224, m => Spec.sha3_224 m
  | .sha3_256, m => Spec.sha3_256 m
  | .sha3_384, m => Spec.sha3_384 m
  | .sha3_512, m => Spec.sha3_512 m
  | .shake128, m => Spec.shake128 m 32
  | .shake256, m => Spec.shake256 m 64

/-- M' = toByte(1, 1) ‖ toByte(|ctx|, 1) ‖ ctx ‖ OID ‖ PH(M) (Algorithm 23, line 21). -/
def preHashFrame (ph : PreHash) (msg ctx : Bytes) : Bytes :=
  toByte 1 1 ++ toByte ctx.length 1 ++ ctx ++ ph.oid ++ ph.digest msg

/-- Algorithm 23, hash_slh_sign, with caller-supplied randomness. -/
def hashSlhSign (p : Params) (msg ctx : Bytes) (ph : PreHash) (sk addrnd : Bytes) : Option Bytes :=
  if ctx.length > 255 then none else some (slhSignInternal p (preHashFrame ph msg ctx) sk addrnd)

/-- Algorithm 25, hash_slh_verify. -/
def hashSlhVerify (p : Params) (msg sig ctx : Bytes) (ph : PreHash) (pk : Bytes) : Bool :=
  if ctx.length > 255 then false else slhVerifyInternal p (preHashFrame ph msg ctx) sig pk

end Spec
