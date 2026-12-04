import Spec
import SpecExt
import Lean.Data.Json

/-!
Runs the executable specification (Spec/, SpecExt/) on the NIST ACVP-Server
vectors in vectors/acvp/{keyGen,sigGen,sigVer}/<parameter set>.json: key
generation, signing (internal, pure and pre-hash; hedged and deterministic)
and verification. Every case of the chosen operations must match.

  acvp [--vectors DIR] [--jobs N] [--sample K] [--ops keyGen,sigGen,sigVer] [SET ...]

--sample K runs the first K cases of each test group only.

SET defaults to all twelve parameter sets.
-/

open Lean Spec

def required [FromJson α] (j : Json) (key : String) : Except String α :=
  j.getObjValAs? α key

def field (j : Json) (key : String) : Except String Bytes := do
  let s : String ← required j key
  match Hex.decode? s with
  | some b => pure b
  | none => throw s!"field {key} is not hexadecimal"

/-- The result of one case: none when it matches, else a description. -/
def runCase (p : Params) (op : String) (g t : Json) : Except String (Option String) := do
  let id : Nat ← required t "tcId"
  if op == "keyGen" then
    let (sk, pk) := slhKeygenInternal p (← field t "skSeed") (← field t "skPrf") (← field t "pkSeed")
    return if sk == (← field t "sk") && pk == (← field t "pk") then none else some s!"keyGen tcId {id}"
  let iface : String ← required g "signatureInterface"
  let preHash : String ← required g "preHash"
  let msg ← field t "message"
  let sig ← field t "signature"
  let ctx ← if iface == "internal" then pure [] else field t "context"
  let ph? ← if preHash == "preHash" then do
      let name : String ← required t "hashAlg"
      match PreHash.ofAcvpName? name with
      | some ph => pure (some ph)
      | none => throw s!"unknown hashAlg {name}"
    else pure none
  if op == "sigVer" then
    let pk ← field t "pk"
    let expect : Bool ← required t "testPassed"
    let got := match iface, ph? with
      | "internal", _ => slhVerifyInternal p msg sig pk
      | _, some ph => hashSlhVerify p msg sig ctx ph pk
      | _, none => slhVerify p msg sig ctx pk
    return if got == expect then none else some s!"sigVer tcId {id}: expected {expect}"
  let sk ← field t "sk"
  let det : Bool ← required g "deterministic"
  let rnd ← if det then pure (block p sk 2) else field t "additionalRandomness"
  let got := match iface, ph? with
    | "internal", _ => some (slhSignInternal p msg sk rnd)
    | _, some ph => hashSlhSign p msg ctx ph sk rnd
    | _, none => slhSign p msg ctx sk rnd
  return if got == some sig then none else some s!"sigGen tcId {id}"

structure RunOptions where
  vectors : String := "../vectors/acvp"
  jobs : Nat := 4
  ops : List String := ["keyGen", "sigGen", "sigVer"]
  /-- Run only the first sample cases of each test group (0: all). -/
  sample : Nat := 0
  sets : List String := []

partial def parseArgs : List String → RunOptions → Except String RunOptions
  | [], o => pure o
  | "--vectors" :: d :: rest, o => parseArgs rest { o with vectors := d }
  | "--jobs" :: n :: rest, o => match n.toNat? with
    | some k => if k == 0 then throw "--jobs must be positive" else parseArgs rest { o with jobs := k }
    | none => throw s!"bad --jobs {n}"
  | "--sample" :: n :: rest, o => match n.toNat? with
    | some k => parseArgs rest { o with sample := k }
    | none => throw s!"bad --sample {n}"
  | "--ops" :: s :: rest, o => parseArgs rest { o with ops := s.splitOn "," }
  | s :: rest, o => parseArgs rest { o with sets := o.sets ++ [s] }

/-- Hash self-tests (FIPS 180-4 and FIPS 202 examples) before any vector. -/
def selfTest : IO Unit := do
  let abc : Bytes := [0x61, 0x62, 0x63]
  let checks : List (String × Bytes × String) := [
    ("SHA-256", sha256 abc, "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"),
    ("SHA-224", sha224 abc, "23097d223405d8228642a477bda255b32aadbce4bda0b3f7e36c9da7"),
    ("SHA-384", sha384 abc, "cb00753f45a35e8bb5a03d699ac65007272c32ab0eded1631a8b605a43ff5bed8086072ba1e7cc2358baeca134c825a7"),
    ("SHA-512/224", sha512_224 abc, "4634270f707b6a54daae7530460842e20e37ed265ceee9a43e8924aa"),
    ("SHA-512/256", sha512_256 abc, "53048e2681941ef99b2e29b76b4c7dabe4c2d0c634fc6d46e0e2f13107e7af23"),
    ("SHA3-256", sha3_256 abc, "3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532"),
    ("SHA3-224", sha3_224 abc, "e642824c3f8cf24ad09234ee7d3c766fc9a3a5168d0c94ad73b46fdf"),
    ("SHA3-384", sha3_384 abc, "ec01498288516fc926459f58e2c6ad8df9b473cb0fc08c2596da7cf0e49be4b298d88cea927ac7f539f1edf228376d25"),
    ("SHA3-512", sha3_512 abc, "b751850b1a57168a5693cd924b6b096e08f621827444f70d884f5d0240d2712e10e116e9192af3c91a7ec57647e3934057340b4cf408d5a56592f8274eec53f0"),
    ("SHAKE128", shake128 [] 32, "7f9c2ba4e88f827d616045507605853ed73b8093f6efbc88eb1a6eacfa66ef26"),
    ("SHAKE256", shake256 [] 32, "46b9dd2b0ba88d13233b3feb743eeb243fcd52ea62b81b82b50c27646ed5762f")]
  for (name, got, want) in checks do
    unless Hex.encode got == want do throw (IO.userError s!"{name} self-test failed: {Hex.encode got}")
  IO.println s!"hash self-tests: {checks.length} passed"

def runFile (o : RunOptions) (set : String) (p : Params) (op : String) : IO Nat := do
  let path := s!"{o.vectors}/{op}/{set}.json"
  let v ← IO.ofExcept (Json.parse (← IO.FS.readFile path))
  let groups : Array Json ← IO.ofExcept (required v "testGroups")
  let mut cases : Array (Json × Json) := #[]
  for g in groups do
    let ps : String ← IO.ofExcept (required g "parameterSet")
    unless ps == set do throw (IO.userError s!"{path}: group for {ps}")
    let ts : Array Json ← IO.ofExcept (required g "tests")
    let ts := if o.sample == 0 then ts else ts.extract 0 o.sample
    for t in ts do cases := cases.push (g, t)
  -- Split the cases into o.jobs interleaved shares, one dedicated thread each.
  let shares := (List.range o.jobs).map fun j =>
    (List.range cases.size).filter (· % o.jobs == j) |>.map (cases[·]!)
  let tasks ← shares.mapM fun share => IO.asTask (prio := .dedicated) do
    let mut failures : Array String := #[]
    for (g, t) in share do
      match runCase p op g t with
      | .ok none => pure ()
      | .ok (some failure) => failures := failures.push failure
      | .error e => failures := failures.push s!"error: {e}"
    return failures
  let mut failures : Array String := #[]
  for task in tasks do
    failures := failures ++ (← IO.ofExcept task.get)
  for f in failures do IO.eprintln s!"{set} FAILED {f}"
  unless failures.isEmpty do throw (IO.userError s!"{set} {op}: {failures.size} of {cases.size} cases failed")
  return cases.size

def main (args : List String) : IO UInt32 := do
  let o ← IO.ofExcept (parseArgs args {})
  selfTest
  let sets := if o.sets.isEmpty then parameterSets.map (·.1) else o.sets
  let mut total := 0
  for set in sets do
    let some p := parameterSets.lookup set | throw (IO.userError s!"unknown parameter set {set}")
    for op in o.ops do
      let start ← IO.monoMsNow
      let n ← runFile o set p op
      total := total + n
      IO.println s!"{set} {op}: {n} cases passed ({(← IO.monoMsNow) - start} ms)"
      (← IO.getStdout).flush
  IO.println s!"acvp: {total} cases passed"
  return 0
