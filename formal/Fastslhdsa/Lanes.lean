import Spec.SlhDsa

/-!
# Multi-lane chain kernels with lane refill (src/slhdsa/kernels/wots.zig)

runJobs gives each lane of the hash engine one WOTS+ chain (a job: a start
hash address, a number of steps and a value); when a lane's chain ends, its
value is stored back and the lane takes the next job with steps left.

This file models that machine as a nondeterministic transition system whose
steps are: advance one lane by one application of F, retire a finished lane
(store its value), skip a job with no steps, or load the next job into an
idle lane. The Zig kernel's schedule (every active lane advances together,
then finished lanes retire and reload in lane order) is one sequence of
these steps, so the theorem covers it and every other interleaving, any lane
count and any refill order.

run_correct: every run from the initial state that ends with all lanes idle
and all jobs taken leaves each job's value equal to its chain (FIPS 205
Algorithm 5 for the job's chain address). progress: a state that is not
final always has a step. The function f stands for F with the job's chain
address and the hash address; wots_sign_lanes instantiates it.
-/

namespace Fastslhdsa.Lanes

variable {α : Type}

/-- steps applications of f from hash address start (Algorithm 5 shape). -/
def chainF (f : Nat → Nat → α → α) (job : Nat) (x : α) (start steps : Nat) : α :=
  (List.range steps).foldl (fun v k => f job (start + k) v) x

theorem chainF_succ (f : Nat → Nat → α → α) (job : Nat) (x : α) (start d : Nat) :
    chainF f job x start (d + 1) = f job (start + d) (chainF f job x start d) := by
  simp [chainF, List.range_succ, List.foldl_append]

structure Lane (α : Type) where
  job : Nat
  hash : Nat
  rem : Nat
  val : α

structure St (α : Type) where
  lanes : List (Option (Lane α))
  values : Nat → α
  next : Nat

/-- The jobs: count, start hash address, steps and initial value of each. -/
structure Jobs (α : Type) where
  len : Nat
  start : Nat → Nat
  steps : Nat → Nat
  init : Nat → α

def target (f : Nat → Nat → α → α) (J : Jobs α) (j : Nat) : α := chainF f j (J.init j) (J.start j) (J.steps j)

inductive Step (f : Nat → Nat → α → α) (J : Jobs α) : St α → St α → Prop where
  | advance (s : St α) (i : Nat) (ln : Lane α) (h : s.lanes[i]? = some (some ln)) (hr : 0 < ln.rem) :
      Step f J s { s with lanes := s.lanes.set i (some ⟨ln.job, ln.hash + 1, ln.rem - 1, f ln.job ln.hash ln.val⟩) }
  | retire (s : St α) (i : Nat) (ln : Lane α) (h : s.lanes[i]? = some (some ln)) (hr : ln.rem = 0) :
      Step f J s ⟨s.lanes.set i none, fun k => if k = ln.job then ln.val else s.values k, s.next⟩
  | skip (s : St α) (hn : s.next < J.len) (hz : J.steps s.next = 0) :
      Step f J s { s with next := s.next + 1 }
  | load (s : St α) (i : Nat) (h : s.lanes[i]? = some none) (hn : s.next < J.len) (hz : J.steps s.next ≠ 0) :
      Step f J s ⟨s.lanes.set i (some ⟨s.next, J.start s.next, J.steps s.next, s.values s.next⟩), s.values,
        s.next + 1⟩

/-- Reflexive-transitive closure of Step. -/
inductive Run (f : Nat → Nat → α → α) (J : Jobs α) : St α → St α → Prop where
  | refl (s : St α) : Run f J s s
  | step (s t u : St α) : Step f J s t → Run f J t u → Run f J s u

def initial (J : Jobs α) (lanes : Nat) : St α := ⟨List.replicate lanes none, J.init, 0⟩

def Held (s : St α) (j : Nat) : Prop := ∃ (i : Nat) (ln : Lane α), s.lanes[i]? = some (some ln) ∧ ln.job = j

structure Inv (f : Nat → Nat → α → α) (J : Jobs α) (s : St α) : Prop where
  lane : ∀ (i : Nat) (ln : Lane α), s.lanes[i]? = some (some ln) → ln.job < s.next ∧
    ∃ d, d + ln.rem = J.steps ln.job ∧ ln.hash = J.start ln.job + d ∧
      ln.val = chainF f ln.job (J.init ln.job) (J.start ln.job) d
  unique : ∀ (i₁ i₂ : Nat) (l₁ l₂ : Lane α), s.lanes[i₁]? = some (some l₁) → s.lanes[i₂]? = some (some l₂) →
    l₁.job = l₂.job → i₁ = i₂
  untaken : ∀ j, s.next ≤ j → s.values j = J.init j
  done : ∀ j, j < s.next → ¬ Held s j → s.values j = target f J j
  bound : s.next ≤ J.len

variable (f : Nat → Nat → α → α) (J : Jobs α)

theorem inv_initial (lanes : Nat) : Inv f J (initial J lanes) where
  lane := by intro i ln h; simp [initial, List.getElem?_replicate] at h
  unique := by intro i₁ _ l₁ _ h; simp [initial, List.getElem?_replicate] at h
  untaken := fun _ _ => rfl
  done := by intro j hj; simp [initial] at hj
  bound := Nat.zero_le _

theorem getElem?_set_self {l : List (Option (Lane α))} {i : Nat} {a : Option (Lane α)} (h : i < l.length) :
    (l.set i a)[i]? = some a := by simp [h]

theorem getElem?_set_ne {l : List (Option (Lane α))} {i k : Nat} {a : Option (Lane α)} (h : i ≠ k) :
    (l.set i a)[k]? = l[k]? := by simp [List.getElem?_set, h]

theorem lt_length_of_getElem? {l : List (Option (Lane α))} {i : Nat} {a : Option (Lane α)}
    (h : l[i]? = some a) : i < l.length := by
  rcases Nat.lt_or_ge i l.length with h' | h'
  · exact h'
  · simp [List.getElem?_eq_none h'] at h

theorem inv_step (s t : St α) (hs : Inv f J s) (hst : Step f J s t) : Inv f J t := by
  cases hst with
  | advance i ln h hr =>
    have hi := lt_length_of_getElem? h
    obtain ⟨hlt, d, hd, hh, hv⟩ := hs.lane i ln h
    constructor
    · intro k lk hk
      by_cases hik : i = k
      · subst hik
        rw [getElem?_set_self hi] at hk
        cases hk
        refine ⟨hlt, d + 1, by simp; omega, by simp [hh]; omega, ?_⟩
        simp only [hv, chainF_succ, hh]
      · rw [getElem?_set_ne hik] at hk; exact hs.lane k lk hk
    · intro i₁ i₂ l₁ l₂ h₁ h₂ he
      by_cases e₁ : i = i₁ <;> by_cases e₂ : i = i₂
      · omega
      · subst e₁; rw [getElem?_set_self hi] at h₁; cases h₁
        rw [getElem?_set_ne e₂] at h₂; exact hs.unique _ _ _ _ h h₂ he
      · subst e₂; rw [getElem?_set_self hi] at h₂; cases h₂
        rw [getElem?_set_ne e₁] at h₁; exact hs.unique _ _ _ _ h₁ h he
      · rw [getElem?_set_ne e₁] at h₁; rw [getElem?_set_ne e₂] at h₂; exact hs.unique _ _ _ _ h₁ h₂ he
    · exact hs.untaken
    · intro j hj hnot
      apply hs.done j hj
      rintro ⟨k, lk, hk, rfl⟩
      apply hnot
      by_cases hik : i = k
      · subst hik; rw [hk] at h; cases h
        exact ⟨i, _, getElem?_set_self hi, rfl⟩
      · exact ⟨k, lk, by rw [getElem?_set_ne hik]; exact hk, rfl⟩
    · exact hs.bound
  | retire i ln h hr =>
    have hi := lt_length_of_getElem? h
    obtain ⟨hlt, d, hd, hh, hv⟩ := hs.lane i ln h
    constructor
    · intro k lk hk
      by_cases hik : i = k
      · subst hik; rw [getElem?_set_self hi] at hk; cases hk
      · rw [getElem?_set_ne hik] at hk; exact hs.lane k lk hk
    · intro i₁ i₂ l₁ l₂ h₁ h₂ he
      by_cases e₁ : i = i₁
      · subst e₁; rw [getElem?_set_self hi] at h₁; cases h₁
      by_cases e₂ : i = i₂
      · subst e₂; rw [getElem?_set_self hi] at h₂; cases h₂
      rw [getElem?_set_ne e₁] at h₁; rw [getElem?_set_ne e₂] at h₂; exact hs.unique _ _ _ _ h₁ h₂ he
    · intro j hj
      simp only at hj ⊢
      rw [if_neg (by omega)]
      exact hs.untaken j hj
    · intro j hj hnot
      simp only
      by_cases hjob : j = ln.job
      · rw [if_pos hjob, hv, hjob, target]
        congr 1; omega
      · rw [if_neg hjob]
        apply hs.done j hj
        rintro ⟨k, lk, hk, rfl⟩
        apply hnot
        by_cases hik : i = k
        · subst hik; rw [hk] at h; cases h; exact absurd rfl hjob
        · exact ⟨k, lk, by rw [getElem?_set_ne hik]; exact hk, rfl⟩
    · exact hs.bound
  | skip hn hz =>
    constructor
    · intro k lk hk
      obtain ⟨hlt, rest⟩ := hs.lane k lk hk
      exact ⟨by simp; omega, rest⟩
    · exact hs.unique
    · intro j hj; exact hs.untaken j (by simp at hj; omega)
    · intro j hj hnot
      simp only at hj
      by_cases hjn : j = s.next
      · subst hjn
        rw [hs.untaken _ (Nat.le_refl _), target, hz]
        rfl
      · exact hs.done j (by omega) hnot
    · simp; omega
  | load i h hn hz =>
    have hi := lt_length_of_getElem? h
    constructor
    · intro k lk hk
      by_cases hik : i = k
      · subst hik; rw [getElem?_set_self hi] at hk; cases hk
        refine ⟨by simp, 0, by simp, by simp, ?_⟩
        simp [chainF, hs.untaken _ (Nat.le_refl _)]
      · rw [getElem?_set_ne hik] at hk
        obtain ⟨hlt, rest⟩ := hs.lane k lk hk
        exact ⟨by simp; omega, rest⟩
    · intro i₁ i₂ l₁ l₂ h₁ h₂ he
      by_cases e₁ : i = i₁ <;> by_cases e₂ : i = i₂
      · omega
      · subst e₁; rw [getElem?_set_self hi] at h₁; cases h₁
        rw [getElem?_set_ne e₂] at h₂
        have := (hs.lane _ _ h₂).1; simp at he; omega
      · subst e₂; rw [getElem?_set_self hi] at h₂; cases h₂
        rw [getElem?_set_ne e₁] at h₁
        have := (hs.lane _ _ h₁).1; simp at he; omega
      · rw [getElem?_set_ne e₁] at h₁; rw [getElem?_set_ne e₂] at h₂; exact hs.unique _ _ _ _ h₁ h₂ he
    · intro j hj; exact hs.untaken j (by simp at hj; omega)
    · intro j hj hnot
      simp only at hj
      have hjn : j ≠ s.next := by
        rintro rfl; exact hnot ⟨i, _, getElem?_set_self hi, rfl⟩
      apply hs.done j (by omega)
      rintro ⟨k, lk, hk, rfl⟩
      apply hnot
      by_cases hik : i = k
      · subst hik; rw [hk] at h; cases h
      · exact ⟨k, lk, by rw [getElem?_set_ne hik]; exact hk, rfl⟩
    · simp; omega

theorem inv_run (s t : St α) (hs : Inv f J s) (hr : Run f J s t) : Inv f J t := by
  induction hr with
  | refl => exact hs
  | step s t u hst _ ih => exact ih (inv_step f J s t hs hst)

/-- Every run that ends with every lane idle and every job taken leaves each
job's value equal to its full chain. -/
theorem run_correct (lanes : Nat) (t : St α) (hr : Run f J (initial J lanes) t)
    (hidle : ∀ (i : Nat) (ln : Lane α), t.lanes[i]? ≠ some (some ln)) (hnext : t.next = J.len) :
    ∀ j, j < J.len → t.values j = target f J j := by
  have hinv := inv_run f J _ t (inv_initial f J lanes) hr
  intro j hj
  apply hinv.done j (by omega)
  rintro ⟨i, ln, hi, _⟩
  exact hidle i ln hi

/-- A state that is not final has a step: no deadlock. -/
theorem progress (s : St α) (hlanes : 0 < s.lanes.length)
    (hnotfinal : (∃ (i : Nat) (ln : Lane α), s.lanes[i]? = some (some ln)) ∨ s.next < J.len) :
    ∃ t, Step f J s t := by
  rcases hnotfinal with ⟨i, ln, h⟩ | hn
  · by_cases hr : ln.rem = 0
    · exact ⟨_, Step.retire s i ln h hr⟩
    · exact ⟨_, Step.advance s i ln h (by omega)⟩
  · by_cases hz : J.steps s.next = 0
    · exact ⟨_, Step.skip s hn hz⟩
    · by_cases hany : ∃ (i : Nat) (ln : Lane α), s.lanes[i]? = some (some ln)
      · obtain ⟨i, ln, h⟩ := hany
        by_cases hr : ln.rem = 0
        · exact ⟨_, Step.retire s i ln h hr⟩
        · exact ⟨_, Step.advance s i ln h (by omega)⟩
      · have h0 : s.lanes[0]? = some none := by
          cases e : s.lanes[0]? with
          | none => rw [List.getElem?_eq_none_iff] at e; omega
          | some o => cases o with
            | none => rfl
            | some ln => exact absurd ⟨0, ln, e⟩ hany
        exact ⟨_, Step.load s 0 h0 hn hz⟩

end Fastslhdsa.Lanes
