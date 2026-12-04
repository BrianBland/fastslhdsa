import Spec.SlhDsa

/-!
# Job order does not change the signature (src/slhdsa/schedule.zig)

A scheduled signature runs its tree jobs, then combine, then its WOTS+ jobs,
on any runner: serial, a thread pool, any order. Each job writes only its
own slots (subtree roots, its part of the signature) with values computed
from the request alone (tree jobs) or from what combine produced (WOTS+
jobs); a claimed flag asserts each job runs once.

Here a job is the list of (slot, value) writes it performs and a memory maps
slots to values. run_perm: when the jobs of a phase write pairwise disjoint
slots, every permutation of the jobs leaves the same memory. two_phase:
with a combine step between the phases that reads the memory, any order of
each phase gives the same final memory.

What the model abstracts: threads may interleave the writes of different
jobs at a finer grain than whole jobs. Writes to disjoint slots commute
(write_comm), and writes_perm shows any permutation of all of a phase's
writes gives the same memory when no two writes share a slot. The model does not cover the pool's synchronisation itself (that every
job runs exactly once and the phases are separated), which the Zig code
asserts at run time (claimed flags, job counters) and the simulation tests.
-/

namespace Fastslhdsa.Jobs

abbrev Memory := Nat → Option Spec.Bytes
abbrev Job := List (Nat × Spec.Bytes)

def write (m : Memory) (w : Nat × Spec.Bytes) : Memory := fun k => if k = w.1 then some w.2 else m k

def runJob (m : Memory) (j : Job) : Memory := j.foldl write m

def run (m : Memory) (jobs : List Job) : Memory := jobs.foldl runJob m

def Disjoint (a b : Job) : Prop := ∀ x ∈ a, ∀ y ∈ b, x.1 ≠ y.1

theorem write_comm (m : Memory) (x y : Nat × Spec.Bytes) (h : x.1 ≠ y.1) :
    write (write m x) y = write (write m y) x := by
  funext k
  simp only [write]
  by_cases hx : k = x.1 <;> by_cases hy : k = y.1
  · exact absurd (hx ▸ hy) h
  · simp [hx, hy, h]
  · simp [hx, hy, Ne.symm h]
  · simp [hx, hy]

theorem write_runJob_comm (m : Memory) (x : Nat × Spec.Bytes) (b : Job) (h : ∀ y ∈ b, x.1 ≠ y.1) :
    runJob (write m x) b = write (runJob m b) x := by
  induction b generalizing m with
  | nil => rfl
  | cons y b ih =>
    simp only [runJob, List.foldl_cons] at ih ⊢
    rw [write_comm m x y (h y (by simp)), ih _ (fun z hz => h z (by simp [hz]))]

theorem runJob_comm (m : Memory) (a b : Job) (h : Disjoint a b) :
    runJob (runJob m a) b = runJob (runJob m b) a := by
  induction a generalizing m with
  | nil => rfl
  | cons x a ih =>
    simp only [runJob, List.foldl_cons] at ih ⊢
    rw [ih (write m x) (fun u hu v hv => h u (by simp [hu]) v hv)]
    congr 1
    exact (write_runJob_comm m x b (fun y hy => h x (by simp) y hy))

/-- Jobs of one phase write disjoint slots: any two are the same job or disjoint. -/
def PairwiseDisjoint (jobs : List Job) : Prop := ∀ a ∈ jobs, ∀ b ∈ jobs, a = b ∨ Disjoint a b

/-- Any order of a phase's jobs gives the same memory. -/
theorem run_perm (m : Memory) (jobs order : List Job) (hperm : jobs.Perm order)
    (hd : PairwiseDisjoint jobs) : run m jobs = run m order := by
  apply List.Perm.foldl_eq' hperm
  intro a ha b hb z
  rcases hd a ha b hb with rfl | hab
  · rfl
  · exact runJob_comm z a b hab

/-- Two phases with combine between them: any order in each phase. -/
theorem two_phase (m : Memory) (treeJobs treeOrder : List Job) (combine : Memory → Memory)
    (wotsJobs : Memory → List Job) (wotsOrder : Memory → List Job)
    (h1 : treeJobs.Perm treeOrder) (d1 : PairwiseDisjoint treeJobs)
    (h2 : ∀ c, (wotsJobs c).Perm (wotsOrder c)) (d2 : ∀ c, PairwiseDisjoint (wotsJobs c)) :
    let c := combine (run m treeJobs)
    run c (wotsJobs c) = (let c' := combine (run m treeOrder); run c' (wotsOrder c')) := by
  simp only
  rw [← run_perm m treeJobs treeOrder h1 d1]
  exact run_perm _ _ _ (h2 _) (d2 _)

theorem eq_of_nodup_map_fst (ws : List (Nat × Spec.Bytes)) (hd : (ws.map Prod.fst).Nodup) :
    ∀ x ∈ ws, ∀ y ∈ ws, x.1 = y.1 → x = y := by
  induction ws with
  | nil => intro x hx; simp at hx
  | cons a ws ih =>
    rw [List.map_cons, List.nodup_cons] at hd
    intro x hx y hy hxy
    simp only [List.mem_cons] at hx hy
    rcases hx with rfl | hx <;> rcases hy with rfl | hy
    · rfl
    · exact absurd (hxy ▸ List.mem_map_of_mem hy) hd.1
    · exact absurd (hxy.symm ▸ List.mem_map_of_mem hx) hd.1
    · exact ih hd.2 x hx y hy hxy

/-- Finer grain: all the writes of a phase, in any interleaving (any
permutation of the concatenated writes), give the same memory when no two
writes share a slot. -/
theorem writes_perm (m : Memory) (ws order : List (Nat × Spec.Bytes)) (hperm : ws.Perm order)
    (hd : (ws.map Prod.fst).Nodup) : ws.foldl write m = order.foldl write m := by
  apply List.Perm.foldl_eq' hperm
  intro x hx y hy z
  by_cases h : x.1 = y.1
  · rw [eq_of_nodup_map_fst ws hd x hx y hy h]
  · exact write_comm z x y h

end Fastslhdsa.Jobs
