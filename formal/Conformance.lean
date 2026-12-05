import Spec
import SpecExt
import Lean.Data.Json

/-!
Generates the language-neutral conformance vectors in vectors/formal/ from
the executable FIPS 205 specification, one file per parameter set:

  conformance SET OUT.json

Every byte string is derived deterministically (SHAKE256 of a label), so
rerunning the generator reproduces the files exactly. Format: docs/FORMAL.md
section 4.
-/

open Lean Spec

def derive (label : String) (n : Nat) : Bytes := shake256 (label.toUTF8.toList.map (BitVec.ofNat 8 ·.toNat)) n

def hex (b : Bytes) : Json := Json.str (Hex.encode b)

def flipBit (b : Bytes) (i : Nat) : Bytes := b.set i (b[i]! ^^^ 1#8)

structure SignCase where
  iface : String
  ph : Option PreHash
  msg : Bytes
  ctx : Bytes
  rnd : Option Bytes

def signWith (p : Params) (sk : Bytes) (c : SignCase) : Option Bytes :=
  let rnd := c.rnd.getD (block p sk 2)
  match c.iface, c.ph with
  | "internal", _ => some (slhSignInternal p c.msg sk rnd)
  | _, some ph => hashSlhSign p c.msg c.ctx ph sk rnd
  | _, none => slhSign p c.msg c.ctx sk rnd

def verifyWith (p : Params) (pk : Bytes) (c : SignCase) (sig : Bytes) : Bool :=
  match c.iface, c.ph with
  | "internal", _ => slhVerifyInternal p c.msg sig pk
  | _, some ph => hashSlhVerify p c.msg sig c.ctx ph pk
  | _, none => slhVerify p c.msg sig c.ctx pk

def caseJson (id : Nat) (c : SignCase) : List (String × Json) :=
  [("tcId", id), ("interface", c.iface),
   ("preHash", match c.ph with | some ph => Json.str ph.acvpName | none => Json.null),
   ("preHashDigest", match c.ph with | some ph => hex (ph.digest c.msg) | none => Json.null),
   ("message", hex c.msg), ("context", if c.iface == "internal" then Json.null else hex c.ctx)]

def main (args : List String) : IO UInt32 := do
  let [set, out] := args | throw (IO.userError "usage: conformance SET OUT.json")
  let some p := parameterSets.lookup set | throw (IO.userError s!"unknown parameter set {set}")
  let index := (parameterSets.map (·.1)).idxOf set
  let label := s!"fastslhdsa conformance {set}"
  -- key generation
  let skSeed := derive (label ++ " sk_seed") p.n
  let skPrf := derive (label ++ " sk_prf") p.n
  let pkSeed := derive (label ++ " pk_seed") p.n
  let (sk, pk) := slhKeygenInternal p skSeed skPrf pkSeed
  let keyGen := Json.arr #[Json.mkObj [("tcId", (1 : Nat)), ("skSeed", hex skSeed), ("skPrf", hex skPrf),
    ("pkSeed", hex pkSeed), ("sk", hex sk), ("pk", hex pk)]]
  -- signing cases: pure (contexts of 0, 1 and 255 bytes; deterministic and
  -- hedged with fixed randomness), one pre-hash function per set (all twelve
  -- across the twelve sets) and internal; plus a 256-byte context.
  let ph := PreHash.all.getD (index % 12) .sha2_256
  let ph2 := PreHash.all.getD ((index + 6) % 12) .sha2_256
  let msg (k : Nat) (len : Nat) := derive (label ++ s!" message {k}") len
  let rnd (k : Nat) := some (derive (label ++ s!" randomness {k}") p.n)
  let fast := p.hp ≤ 4
  let cases : List SignCase :=
    [ ⟨"pure", none, msg 1 33, [], none⟩,
      ⟨"pure", none, msg 2 64, derive (label ++ " context 255") 255, rnd 2⟩,
      ⟨"prehash", some ph, msg 3 100, derive (label ++ " context 1") 1, none⟩,
      ⟨"internal", none, msg 4 47, [], rnd 4⟩ ] ++
    (if fast then [⟨"pure", none, [], derive (label ++ " context 17") 17, rnd 5⟩,
                   ⟨"prehash", some ph2, msg 6 1000, [], rnd 6⟩] else [])
  let mut sigGen : Array Json := #[]
  let mut sigVer : Array Json := #[]
  let mut id := 1
  let mut vid := 1
  for c in cases do
    let some sig := signWith p sk c | throw (IO.userError "signing failed")
    unless verifyWith p pk c sig do throw (IO.userError "self-check failed")
    sigGen := sigGen.push (Json.mkObj (caseJson id c ++
      [("randomness", match c.rnd with | some r => hex r | none => Json.null), ("signature", hex sig)]))
    id := id + 1
    -- the valid signature and its invalid variants; the signature is given
    -- as an edit of signing case sigId's signature to keep the files small
    let edit (op : String) (i : Nat) : Json := Json.mkObj [("op", op), ("index", i)]
    let variants : List (Bytes × Json × Bytes × Bytes × Bool × String) :=
      [ (sig, edit "none" 0, pk, c.msg, true, "valid"),
        (flipBit sig 0, edit "xor01" 0, pk, c.msg, false, "randomizer bit flipped"),
        (flipBit sig (sig.length / 2), edit "xor01" (sig.length / 2), pk, c.msg, false, "signature bit flipped"),
        (flipBit sig (sig.length - 1), edit "xor01" (sig.length - 1), pk, c.msg, false, "last signature bit flipped"),
        (sig.take (sig.length - 1), edit "truncate" (sig.length - 1), pk, c.msg, false, "signature one byte short"),
        (sig ++ [0#8], edit "append00" sig.length, pk, c.msg, false, "signature one byte long"),
        (sig, edit "none" 0, flipBit pk (pk.length - 1), c.msg, false, "public key bit flipped"),
        (sig, edit "none" 0, pk, flipBit (c.msg ++ [0#8]) 0, false, "message changed") ]
    for (s, e, k, m, valid, reason) in variants do
      let c' := { c with msg := m }
      unless verifyWith p k c' s == valid do throw (IO.userError s!"variant {reason} unexpected")
      sigVer := sigVer.push (Json.mkObj (caseJson vid c' ++
        [("pk", hex k), ("sigId", Json.num ((id - 1 : Nat) : JsonNumber)), ("signatureEdit", e), ("valid", valid), ("reason", reason)]))
      vid := vid + 1
    if c.iface != "internal" then
      let c' := { c with ctx := c.ctx ++ [0x5a#8] }
      unless !verifyWith p pk c' sig do throw (IO.userError "context variant unexpected")
      let reason := if c.ctx.length == 255 then "context of 256 bytes" else "context changed"
      sigVer := sigVer.push (Json.mkObj (caseJson vid c' ++
        [("pk", hex pk), ("sigId", Json.num ((id - 1 : Nat) : JsonNumber)), ("signatureEdit", edit "none" 0), ("valid", false), ("reason", reason)]))
      vid := vid + 1
  -- signing with a 256-byte context fails
  let long : SignCase := ⟨"pure", none, msg 7 10, derive (label ++ " context 256") 256, none⟩
  unless (signWith p sk long).isNone do throw (IO.userError "256-byte context signed")
  sigGen := sigGen.push (Json.mkObj (caseJson id long ++ [("randomness", Json.null), ("error", "context_too_long")]))
  let doc := Json.mkObj [
    ("parameterSet", set),
    ("generator", "formal/.lake/build/bin/conformance: the Lean executable FIPS 205 specification (formal/Spec)"),
    ("keyGen", keyGen), ("sigGen", Json.arr sigGen), ("sigVer", Json.arr sigVer)]
  IO.FS.writeFile out (doc.compress ++ "\n")
  IO.println s!"{set}: {sigGen.size} signing, {sigVer.size} verification cases"
  return 0
