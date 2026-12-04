import Fastslhdsa.Lanes
import Fastslhdsa.Encoding

/-!
# WOTS+ signing and public-key recovery on the lane machine

Wots.sign and Wots.ends of src/slhdsa/kernels/wots.zig: the chain lengths
come from chainLengths (zigChainLengths, proved equal to the FIPS digits),
the secret values from PRF, and the chains run on the lane machine. For any
run of the machine that finishes, the values are the chains of FIPS 205
Algorithms 7 and 8.
-/

namespace Fastslhdsa
open Spec Lanes

theorem flatMap_congr {α β : Type} {l : List α} {f g : α → List β} (h : ∀ x ∈ l, f x = g x) :
    l.flatMap f = l.flatMap g := by
  induction l with
  | nil => rfl
  | cons a l ih =>
    simp only [List.flatMap_cons]
    rw [h a (by simp), ih (fun x hx => h x (by simp [hx]))]

/-- F with the chain address j and hash address h of a WOTS_HASH address. -/
def wotsStep (p : Params) (pkSeed : Bytes) (adrs : Adrs) (j h : Nat) (v : Bytes) : Bytes :=
  F p pkSeed { adrs with word2 := j, word3 := h } v

theorem chainF_eq_chain (p : Params) (pkSeed : Bytes) (adrs : Adrs) (j : Nat) (x : Bytes) (s d : Nat) :
    chainF (wotsStep p pkSeed adrs) j x s d = chain p x s d pkSeed { adrs with word2 := j } := rfl

/-- The signing jobs: chain j starts at its secret value and runs digit j steps. -/
def signJobs (p : Params) (msg skSeed pkSeed : Bytes) (adrs : Adrs) : Jobs Bytes where
  len := p.len
  start := fun _ => 0
  steps := fun j => (zigChainLengths p msg)[j]!
  init := fun j => PRF p pkSeed skSeed { wotsSkAdrs adrs with word2 := j }

/-- Any finished run of the signing jobs holds the FIPS 205 WOTS+ signature. -/
theorem wots_sign_lanes (p : Params) (msg skSeed pkSeed : Bytes) (adrs : Adrs) (lanes : Nat)
    (t : St Bytes) (hr : Run (wotsStep p pkSeed adrs) (signJobs p msg skSeed pkSeed adrs)
      (initial (signJobs p msg skSeed pkSeed adrs) lanes) t)
    (hidle : ∀ (i : Nat) (ln : Lane Bytes), t.lanes[i]? ≠ some (some ln)) (hnext : t.next = p.len) :
    (List.range p.len).flatMap t.values = wotsSign p msg skSeed pkSeed adrs := by
  have h := run_correct _ _ lanes t hr hidle hnext
  simp only [wotsSign]
  apply flatMap_congr
  intro j hj
  rw [List.mem_range] at hj
  rw [h j hj, target, chainF_eq_chain]
  simp [signJobs, zigChainLengths_eq]

/-- The recovery jobs: chain j starts at signature block j, hash address
digit j, and runs w - 1 - digit j steps. -/
def endsJobs (p : Params) (sig msg : Bytes) : Jobs Bytes where
  len := p.len
  start := fun j => (zigChainLengths p msg)[j]!
  steps := fun j => p.w - 1 - (zigChainLengths p msg)[j]!
  init := fun j => block p sig j

/-- Any finished run of the recovery jobs, compressed with T_len, is FIPS 205
wots_pkFromSig (Algorithm 8). -/
theorem wots_ends_lanes (p : Params) (sig msg pkSeed : Bytes) (adrs : Adrs) (lanes : Nat)
    (t : St Bytes) (hr : Run (wotsStep p pkSeed adrs) (endsJobs p sig msg) (initial (endsJobs p sig msg) lanes) t)
    (hidle : ∀ (i : Nat) (ln : Lane Bytes), t.lanes[i]? ≠ some (some ln)) (hnext : t.next = p.len) :
    T p pkSeed (wotsPkAdrs adrs) ((List.range p.len).flatMap t.values) = wotsPkFromSig p sig msg pkSeed adrs := by
  have h := run_correct _ _ lanes t hr hidle hnext
  simp only [wotsPkFromSig]
  congr 1
  apply flatMap_congr
  intro j hj
  rw [List.mem_range] at hj
  rw [h j hj, target, chainF_eq_chain]
  simp [endsJobs, zigChainLengths_eq]

end Fastslhdsa
