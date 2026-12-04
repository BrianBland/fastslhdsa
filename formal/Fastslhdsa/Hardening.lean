/-!
# Always-hardened signing under a single fault (docs/HARDENING.md)

A model of SlhDsa(p).sign's checks (src/slhdsa/slhdsa.zig, hardening.zig)
with every computation abstract:

- R = PRF_msg(...)          (rand)        recomputed at release (randCheck)
- D = digest of R           (digest)      md, idx_tree, idx_leaf
- FORS pass: (SIG_FORS, PK_FORS) of D     (fors); twin pass PK_FORS (forsTwin)
- layer j pass: (SIG_XMSS_j, root_j) signing message_j at D's position (xmss j);
  twin root (twin j) for j < d - 1, PK.root for the top layer
- release: R recomputed must equal R, and the assembled signature must verify.

A fault replaces the whole output of exactly one of these computations by an
arbitrary value (so it covers any number of bit flips inside one pass, a
stronger model than one flipped bit), or forces the verifier's answer. The
twin passes compute the same function of D as the primary pass's root
(Clean.twin_eq, Clean.forsTwin_eq): that is what "recomputed from SK.seed,
PK.seed and the addresses" means.

Proved, for every single fault:
- signed_canonical: whenever a signature is released, every message a WOTS+
  key signed in it (PK_FORS at layer 0, root_(j-1) at layer j) is the
  canonical value for the position actually used: the FORS public key of D,
  or the true root of the tree below. So no WOTS+ key ever signs two
  different messages, the property hardening exists for. No assumption on
  the hash functions.
- released_clean: if the only signature with the clean randomizer that
  verifies is the clean one (Unique, which fails only on a hash collision or
  second preimage inside verification and is assumed, not proved), every
  released signature is the signature the fault-free run releases.

Not modelled: faults that persist across passes in shared inputs (SK.seed,
PK.seed) or skip instructions, more than one fault, and faults in the
comparison itself; docs/HARDENING.md discusses them. The correspondence of
this model with slhdsa.zig is by inspection, and dst/ tests it by injecting
faults into the real code.
-/

namespace Fastslhdsa.Hardening

variable {D V S : Type} [DecidableEq V]

/-- The clean computations. -/
structure Clean (D V S : Type) where
  r : V
  digest : V → D
  fors : D → V × V
  forsTwin : D → V
  xmss : Nat → V → D → V × V
  twin : Nat → D → V
  pkRoot : V
  layers : Nat
  assemble : V → V → List V → S
  verify : S → Bool
  rOf : S → V
  forsTwin_eq : ∀ d, (fors d).2 = forsTwin d
  twin_eq : ∀ j m d, (xmss j m d).2 = twin j d

inductive Fault (D V : Type) where
  | none
  | rand (v : V)
  | randCheck (v : V)
  | digest (d : D)
  | fors (p : V × V)
  | forsTwin (v : V)
  | xmss (j : Nat) (p : V × V)
  | twin (j : Nat) (v : V)
  | verify (b : Bool)

variable (c : Clean D V S)

def rUsed : Fault D V → V
  | .rand v => v
  | _ => c.r

def dUsed : Fault D V → D
  | .digest d => d
  | f => c.digest (rUsed c f)

def forsUsed : Fault D V → V × V
  | .fors p => p
  | f => c.fors (dUsed c f)

def forsTwinUsed : Fault D V → V
  | .forsTwin v => v
  | f => c.forsTwin (dUsed c f)

def xmssUsed (f : Fault D V) (j : Nat) (m : V) : V × V :=
  match f with
  | .xmss k p => if k = j then p else c.xmss j m (dUsed c f)
  | _ => c.xmss j m (dUsed c f)

/-- The value root j is compared with: its twin, or PK.root at the top. -/
def checkUsed (f : Fault D V) (j : Nat) : V :=
  if j + 1 < c.layers then
    match f with
    | .twin k v => if k = j then v else c.twin j (dUsed c f)
    | _ => c.twin j (dUsed c f)
  else c.pkRoot

/-- The hypertree layers from layer j on with message m: the XMSS signatures
and the messages signed, or none when a root check fails. -/
def layersFrom (f : Fault D V) : Nat → Nat → V → Option (List V × List V)
  | 0, _, _ => some ([], [])
  | n + 1, j, m =>
    let (s, root) := xmssUsed c f j m
    if root = checkUsed c f j then
      (layersFrom f n (j + 1) root).map fun (sigs, msgs) => (s :: sigs, m :: msgs)
    else none

def rCheckUsed : Fault D V → V
  | .randCheck v => v
  | _ => c.r

def verifyUsed (f : Fault D V) (σ : S) : Bool :=
  match f with
  | .verify b => b
  | _ => c.verify σ

/-- The signature assembled under fault f and the messages its WOTS+ keys
signed, if the FORS twin and every root check pass. -/
def candidate (f : Fault D V) : Option (S × List V) :=
  if (forsUsed c f).2 = forsTwinUsed c f then
    (layersFrom c f c.layers 0 (forsUsed c f).2).map fun r => (c.assemble (rUsed c f) (forsUsed c f).1 r.1, r.2)
  else none

/-- Hardened signing under fault f: the released signature and the messages
the WOTS+ keys signed, or none (FaultDetected). -/
def exec (f : Fault D V) : Option (S × List V) :=
  match candidate c f with
  | none => none
  | some (σ, msgs) =>
    if rCheckUsed c f = rUsed c f ∧ verifyUsed c f σ = true then some (σ, msgs) else none

theorem exec_some (f : Fault D V) (σ : S) (msgs : List V) (h : exec c f = some (σ, msgs)) :
    candidate c f = some (σ, msgs) ∧ rCheckUsed c f = rUsed c f ∧ verifyUsed c f σ = true := by
  unfold exec at h
  split at h
  · simp at h
  · rename_i σ' msgs' hc
    split at h
    · rename_i hok
      simp only [Option.some.injEq, Prod.mk.injEq] at h
      obtain ⟨rfl, rfl⟩ := h
      exact ⟨hc, hok⟩
    · simp at h

/-- The canonical message of layer j's WOTS+ key at position d: the FORS
public key at layer 0, the root of the tree below otherwise. -/
def canonical (d : D) (j : Nat) : V := if j = 0 then c.forsTwin d else c.twin (j - 1) d

/-- A root that passed its check below the top layer is the true root. -/
theorem root_checked (f : Fault D V) (j : Nat) (m : V) (hj : j + 1 < c.layers)
    (h : (xmssUsed c f j m).2 = checkUsed c f j) : (xmssUsed c f j m).2 = c.twin j (dUsed c f) := by
  unfold checkUsed at h
  rw [if_pos hj] at h
  cases f with
  | xmss k p =>
    simp only [xmssUsed] at h ⊢
    split
    · rename_i hk; rw [if_pos hk] at h; exact h
    · rw [c.twin_eq]
  | twin k v =>
    simp only [xmssUsed, c.twin_eq] at h ⊢
  | _ => simp only [xmssUsed, c.twin_eq]

theorem layersFrom_msgs (f : Fault D V) :
    ∀ n j m sigs msgs, j + n = c.layers → (0 < n → m = canonical c (dUsed c f) j) →
      layersFrom c f n j m = some (sigs, msgs) →
      msgs.length = n ∧ ∀ i (h : i < msgs.length), msgs[i] = canonical c (dUsed c f) (j + i) := by
  intro n
  induction n with
  | zero =>
    intro j m sigs msgs _ _ h
    simp only [layersFrom, Option.some.injEq, Prod.mk.injEq] at h
    obtain ⟨-, rfl⟩ := h
    exact ⟨rfl, fun i h => absurd h (Nat.not_lt_zero _)⟩
  | succ n ih =>
    intro j m sigs msgs hlen hm h
    simp only [layersFrom] at h
    split at h
    · rename_i hroot
      cases e : layersFrom c f n (j + 1) (xmssUsed c f j m).2 with
      | none => rw [e] at h; simp at h
      | some r =>
        rw [e] at h
        simp only [Option.map_some, Option.some.injEq, Prod.mk.injEq] at h
        obtain ⟨-, rfl⟩ := h
        have hnext : 0 < n → (xmssUsed c f j m).2 = canonical c (dUsed c f) (j + 1) := by
          intro hn
          rw [root_checked c f j m (by omega) hroot, canonical, if_neg (by omega)]
          rfl
        obtain ⟨hl, hi⟩ := ih (j + 1) _ r.1 r.2 (by omega) hnext e
        refine ⟨by simp [hl], ?_⟩
        intro i hi'
        cases i with
        | zero => simp only [List.getElem_cons_zero, Nat.add_zero]; exact hm (by omega)
        | succ i =>
          simp only [List.getElem_cons_succ]
          rw [hi i (by simp at hi'; omega)]
          congr 1; omega
    · simp at h

/-- Whenever hardened signing releases a signature under any single fault,
every message a WOTS+ key signed is the canonical one for the position the
signature uses: no WOTS+ key signs two different messages. -/
theorem signed_canonical (f : Fault D V) (σ : S) (msgs : List V) (h : exec c f = some (σ, msgs)) :
    msgs.length = c.layers ∧ ∀ i (hi : i < msgs.length), msgs[i] = canonical c (dUsed c f) i := by
  have hc := (exec_some c f σ msgs h).1
  unfold candidate at hc
  split at hc
  · rename_i hfors
    have hfpk : (forsUsed c f).2 = c.forsTwin (dUsed c f) := by
      cases f with
      | fors p => simp only [forsUsed, forsTwinUsed] at hfors ⊢; exact hfors
      | forsTwin v => simp only [forsUsed, c.forsTwin_eq]
      | _ => simp only [forsUsed, c.forsTwin_eq]
    cases e : layersFrom c f c.layers 0 (forsUsed c f).2 with
    | none => rw [e] at hc; simp at hc
    | some r =>
      rw [e] at hc
      simp only [Option.map_some, Option.some.injEq, Prod.mk.injEq] at hc
      obtain ⟨-, rfl⟩ := hc
      have := layersFrom_msgs c f c.layers 0 (forsUsed c f).2 r.1 r.2 (by omega)
        (fun _ => by rw [hfpk, canonical, if_pos rfl]) e
      simpa using this
  · simp at hc

theorem layersFrom_verify (b : Bool) :
    ∀ n j m, layersFrom c (.verify b) n j m = layersFrom c .none n j m := by
  intro n
  induction n with
  | zero => intro j m; rfl
  | succ n ih =>
    intro j m
    simp only [layersFrom, ih]
    rfl

theorem candidate_verify (b : Bool) : candidate c (.verify b) = candidate c .none := by
  unfold candidate
  simp only [layersFrom_verify]
  rfl

/-- With at most one valid signature per randomizer (an assumption about the
hash functions, not proved), every signature released under any single
fault is the clean one. -/
theorem released_clean (σ0 : S) (msgs0 : List V) (hclean : exec c .none = some (σ0, msgs0))
    (rOf_assemble : ∀ r fs sigs, c.rOf (c.assemble r fs sigs) = r)
    (unique : ∀ σ σ', c.verify σ = true → c.rOf σ = c.r → c.verify σ' = true → c.rOf σ' = c.r → σ = σ')
    (f : Fault D V) (σ : S) (msgs : List V) (h : exec c f = some (σ, msgs)) : σ = σ0 := by
  obtain ⟨hc0, -, hv0⟩ := exec_some c .none σ0 msgs0 hclean
  obtain ⟨hc, hr, hv⟩ := exec_some c f σ msgs h
  -- the candidate carries the randomizer that was used
  have hR : ∀ f' σ' msgs', candidate c f' = some (σ', msgs') → c.rOf σ' = rUsed c f' := by
    intro f' σ' msgs' h'
    unfold candidate at h'
    split at h'
    · cases e : layersFrom c f' c.layers 0 (forsUsed c f').2 with
      | none => rw [e] at h'; simp at h'
      | some r =>
        rw [e] at h'
        simp only [Option.map_some, Option.some.injEq, Prod.mk.injEq] at h'
        rw [← h'.1, rOf_assemble]
    · simp at h'
  cases f with
  | verify b =>
    rw [candidate_verify, hc0] at hc
    simp only [Option.some.injEq, Prod.mk.injEq] at hc
    exact hc.1.symm
  | _ =>
    first
    | exact unique σ σ0 hv (by rw [hR _ _ _ hc]; first | rfl | exact hr.symm) hv0 (hR _ _ _ hc0)

end Fastslhdsa.Hardening
