import Spec
import SpecExt
open Spec

def timeIt (name : String) (n : Nat) (f : Nat → Bytes) : IO Unit := do
  let t0 ← IO.monoNanosNow
  let mut acc : Nat := 0
  for i in [0:n] do
    acc := acc + (f i).length
  let t1 ← IO.monoNanosNow
  IO.println s!"{name}: {(t1 - t0) / n / 1000} us per call ({acc})"

def main : IO Unit := do
  let m : Bytes := (List.range 102).map (BitVec.ofNat 8)
  let p := sha2_128s
  let pk : Bytes := (List.range 16).map (BitVec.ofNat 8)
  let adrs : Adrs := { Adrs.zero with layer := 3, tree := 12345678901234 }
  let blk : Bytes := (List.range 64).map (BitVec.ofNat 8)
  timeIt "pad" 2000 (fun i => SHA256.pad (BitVec.ofNat 8 i :: m))
  timeIt "blockAt" 2000 (fun i => SHA256.blockAt (SHA256.pad (BitVec.ofNat 8 i :: m)) 1)
  timeIt "blockWords" 2000 (fun i => (SHA256.blockWords (BitVec.ofNat 8 i :: blk)).map (fun _ => (0 : BitVec 8)))
  timeIt "compress" 2000 (fun i => (SHA256.compress SHA256.H0 (BitVec.ofNat 8 i :: blk)).map (fun _ => (0 : BitVec 8)))
  timeIt "sha256 102B" 2000 (fun i => sha256 (BitVec.ofNat 8 i :: m))
  timeIt "sha512 102B" 2000 (fun i => sha512 (BitVec.ofNat 8 i :: m))
  timeIt "shake256 64B" 2000 (fun i => shake256 (BitVec.ofNat 8 i :: m.take 63) 16)
  timeIt "adrs.compress" 2000 (fun i => ({ adrs with word3 := i }).compress)
  timeIt "toByte" 2000 (fun i => toByte i 12)
  timeIt "F sha2" 2000 (fun i => F p pk { adrs with word3 := i } pk)
  timeIt "F shake" 2000 (fun i => F shake_128s pk { adrs with word3 := i } pk)
  timeIt "chain 15" 100 (fun i => chain p pk 0 15 pk { adrs with word2 := i })
