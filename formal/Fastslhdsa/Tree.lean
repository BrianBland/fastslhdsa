import Spec.Correctness

/-!
# Trees from subtrees: the climb of src/slhdsa/schedule.zig

schedule.climb hashes a row of 2^c nodes of one subtree level by level, in
place (nodes[pair] = H(nodes[2 pair] ‖ nodes[2 pair + 1]) for ascending
pair), records the sibling of the signing leaf's ancestor on each level,
and returns the subtree root. Tree jobs run it from the leaves of a subtree;
combine runs it again from the subtree roots.

- halve_get: the in-place loop computes every parent from the original row
  (each read index 2 pair, 2 pair + 1 is at least pair, so not yet
  overwritten).
- zigClimb_correct: for any node function N whose parents hash their
  children as XMSS and FORS nodes do (xmssNode_parent, forsNode_parent), the
  climb returns N at the top and, on every level h, the authentication node
  N((leaf >> h) xor 1, h).
- split_auth: the authentication nodes of a subtree job (levels below s)
  followed by those of combine (levels s and up) are exactly FIPS 205's
  authentication path, for every subtree height s.
-/

namespace Fastslhdsa
open Spec

/-- The parent relation of a hash tree: N at height z + 1 hashes its children. -/
def Parents (Hn : Nat → Nat → Bytes → Bytes) (N : Nat → Nat → Bytes) : Prop :=
  ∀ i z, N i (z + 1) = Hn (z + 1) i (N (2 * i) z ++ N (2 * i + 1) z)

/-- XMSS nodes (Algorithm 9) form a hash tree with H at the TREE address. -/
theorem xmssNode_parent (p : Params) (skSeed pkSeed : Bytes) (adrs : Adrs) :
    Parents (fun z i m => H p pkSeed { adrs.setTypeAndClear TREE with word2 := z, word3 := i } m)
      (fun i z => xmssNode p skSeed i z pkSeed adrs) := by
  intro i z; rfl

/-- FORS nodes (Algorithm 15) form a hash tree. -/
theorem forsNode_parent (p : Params) (skSeed pkSeed : Bytes) (adrs : Adrs) :
    Parents (fun z i m => H p pkSeed { adrs with word2 := z, word3 := i } m)
      (fun i z => forsNode p skSeed i z pkSeed adrs) := by
  intro i z; rfl

/-- One level of schedule.climb's inner loop, in place. -/
def halve (Hn : Nat → Nat → Bytes → Bytes) (height offset : Nat) (nodes : List Bytes) (count : Nat) : List Bytes :=
  (List.range count).foldl
    (fun acc pair => acc.set pair (Hn height (offset + pair) (acc[2 * pair]! ++ acc[2 * pair + 1]!))) nodes

theorem getElem!_set_ne' (l : List Bytes) (i k : Nat) (a : Bytes) (h : i ≠ k) : (l.set i a)[k]! = l[k]! := by
  simp only [List.getElem!_eq_getElem?_getD, List.getElem?_set, h, if_false]

theorem getElem!_set_eq' (l : List Bytes) (i : Nat) (a : Bytes) (h : i < l.length) : (l.set i a)[i]! = a := by
  simp [List.getElem!_eq_getElem?_getD, h]

theorem halve_inv (Hn : Nat → Nat → Bytes → Bytes) (height offset : Nat) (nodes : List Bytes)
    (m : Nat) (hm : 2 * m ≤ nodes.length) :
    let acc := (List.range m).foldl
      (fun acc pair => acc.set pair (Hn height (offset + pair) (acc[2 * pair]! ++ acc[2 * pair + 1]!))) nodes
    acc.length = nodes.length ∧
      (∀ k, k < m → acc[k]! = Hn height (offset + k) (nodes[2 * k]! ++ nodes[2 * k + 1]!)) ∧
      (∀ k, m ≤ k → acc[k]! = nodes[k]!) := by
  induction m with
  | zero => simp
  | succ m ih =>
    obtain ⟨hlen, hdone, hrest⟩ := ih (by omega)
    simp only [List.range_succ, List.foldl_append, List.foldl_cons, List.foldl_nil]
    generalize (List.range m).foldl
      (fun acc pair => acc.set pair (Hn height (offset + pair) (acc[2 * pair]! ++ acc[2 * pair + 1]!))) nodes = acc
      at hlen hdone hrest
    rw [hrest (2 * m) (by omega), hrest (2 * m + 1) (by omega)]
    refine ⟨by simp [hlen], ?_, ?_⟩
    · intro k hk
      by_cases hkm : k = m
      · subst hkm; rw [getElem!_set_eq' _ _ _ (by omega)]
      · rw [getElem!_set_ne' _ _ _ _ (Ne.symm hkm), hdone k (by omega)]
    · intro k hk
      rw [getElem!_set_ne' _ _ _ _ (by omega), hrest k (by omega)]

theorem halve_get (Hn : Nat → Nat → Bytes → Bytes) (height offset : Nat) (nodes : List Bytes)
    (count : Nat) (hc : 2 * count ≤ nodes.length) (k : Nat) (hk : k < count) :
    (halve Hn height offset nodes count)[k]! = Hn height (offset + k) (nodes[2 * k]! ++ nodes[2 * k + 1]!) :=
  (halve_inv Hn height offset nodes count hc).2.1 k hk

theorem halve_length (Hn : Nat → Nat → Bytes → Bytes) (height offset : Nat) (nodes : List Bytes)
    (count : Nat) (hc : 2 * count ≤ nodes.length) : (halve Hn height offset nodes count).length = nodes.length :=
  (halve_inv Hn height offset nodes count hc).1

/-- schedule.climb from height height with 2^c nodes of the subtree whose top
node has index tn: (authentication nodes, root). -/
def zigClimb (Hn : Nat → Nat → Bytes → Bytes) (tn : Nat) : Nat → Nat → Nat → List Bytes → List Bytes × Bytes
  | 0, _, _, nodes => ([], nodes[0]!)
  | c + 1, height, pos, nodes =>
    let sibling := nodes[pos ^^^ 1]!
    let nodes := halve Hn (height + 1) (tn * 2 ^ c) nodes (2 ^ c)
    let rest := zigClimb Hn tn c (height + 1) (pos >>> 1) nodes
    (sibling :: rest.1, rest.2)

theorem xor_one_add (a b k : Nat) (hk : 0 < k) (hb : b < 2 ^ k) :
    (2 ^ k * a + b) ^^^ 1 = 2 ^ k * a + (b ^^^ 1) := by
  rw [xor_one_eq, xor_one_eq]
  have h2 : 2 ^ k = 2 * 2 ^ (k - 1) := by
    rw [← Nat.pow_succ']; congr 1; omega
  have hmod : (2 ^ k * a + b) % 2 = b % 2 := by
    rw [h2, Nat.mul_assoc, Nat.mul_add_mod]
  rw [hmod]
  split <;> omega

theorem xor_one_lt (b k : Nat) (hk : 0 < k) (hb : b < 2 ^ k) : b ^^^ 1 < 2 ^ k := by
  rw [xor_one_eq]
  have h2 : 2 ^ k = 2 * 2 ^ (k - 1) := by
    rw [← Nat.pow_succ']; congr 1; omega
  split <;> omega

theorem zigClimb_correct (Hn : Nat → Nat → Bytes → Bytes) (N : Nat → Nat → Bytes) (hN : Parents Hn N)
    (tn : Nat) : ∀ c height pos nodes, pos < 2 ^ c → 2 ^ c ≤ nodes.length →
      (∀ j, j < 2 ^ c → nodes[j]! = N (2 ^ c * tn + j) height) →
      (zigClimb Hn tn c height pos nodes).2 = N tn (height + c) ∧
      (zigClimb Hn tn c height pos nodes).1 =
        (List.range c).map (fun h => N (((2 ^ c * tn + pos) >>> h) ^^^ 1) (height + h)) := by
  intro c
  induction c with
  | zero =>
    intro height pos nodes _ hlen hn
    simp [zigClimb, hn 0 (by decide)]
  | succ c ih =>
    intro height pos nodes hpos hlen hn
    have hc2 : 2 ^ (c + 1) = 2 * 2 ^ c := Nat.pow_succ'
    have hhalf : 2 * 2 ^ c ≤ nodes.length := by omega
    -- the next row holds the parents
    have hnext : ∀ j, j < 2 ^ c → (halve Hn (height + 1) (tn * 2 ^ c) nodes (2 ^ c))[j]! =
        N (2 ^ c * tn + j) (height + 1) := by
      intro j hj
      have h1 : 2 * j < 2 ^ (c + 1) := by omega
      have h2 : 2 * j + 1 < 2 ^ (c + 1) := by omega
      have e1 : tn * 2 ^ c + j = 2 ^ c * tn + j := by rw [Nat.mul_comm]
      have e2 : 2 ^ (c + 1) * tn + 2 * j = 2 * (2 ^ c * tn + j) := by
        rw [hc2, Nat.mul_add, Nat.mul_assoc]
      have e3 : 2 ^ (c + 1) * tn + (2 * j + 1) = 2 * (2 ^ c * tn + j) + 1 := by
        rw [hc2, Nat.mul_add, Nat.mul_assoc, Nat.add_assoc]
      rw [halve_get _ _ _ _ _ hhalf j hj, hn (2 * j) h1, hn (2 * j + 1) h2, hN, e1, e2, e3]
    have hpos' : pos >>> 1 < 2 ^ c := by rw [Nat.shiftRight_eq_div_pow]; omega
    obtain ⟨hroot, hauth⟩ := ih (height + 1) (pos >>> 1) _ hpos'
      (by rw [halve_length _ _ _ _ _ hhalf]; omega) hnext
    simp only [zigClimb]
    refine ⟨by rw [hroot]; congr 1; omega, ?_⟩
    rw [hauth, List.range_succ_eq_map, List.map_cons, List.map_map]
    have hx := xor_one_lt pos (c + 1) (by omega) hpos
    have e : (2 ^ (c + 1) * tn + pos) >>> 1 = 2 ^ c * tn + pos >>> 1 := by
      rw [hc2, Nat.mul_assoc]
      generalize 2 ^ c * tn = x
      simp only [Nat.shiftRight_eq_div_pow, Nat.pow_one]
      omega
    congr 1
    · rw [hn _ hx, Nat.shiftRight_zero, xor_one_add _ _ _ (by omega) hpos]
      rfl
    · apply List.map_congr_left
      intro h _
      simp only [Function.comp_apply]
      rw [show h.succ = 1 + h by omega, Nat.shiftRight_add, e]
      congr 1
      omega

end Fastslhdsa

namespace Fastslhdsa
open Spec

theorem map_range_get (g : Nat → Bytes) (n k : Nat) (hk : k < n) : ((List.range n).map g)[k]! = g k := by
  simp [List.getElem!_eq_getElem?_getD, hk]

theorem pow_split (H s : Nat) (hs : s ≤ H) : 2 ^ s * 2 ^ (H - s) = 2 ^ H := by
  rw [← Nat.pow_add]; congr 1; omega

/-- A tree of height H with top node tn, split into subtrees of height s:
the subtree job holding leaf idx and then combine over the 2^(H-s) subtree
roots return FIPS 205's authentication path of the leaf (levels below s
from the job, the rest from combine) and the root. -/
theorem split_auth (Hn : Nat → Nat → Bytes → Bytes) (N : Nat → Nat → Bytes) (hN : Parents Hn N)
    (H s tn idx job : Nat) (hs : s ≤ H) (hidx : idx < 2 ^ H) (hjob : job = 2 ^ (H - s) * tn + (idx >>> s)) :
    (zigClimb Hn job s 0 (idx % 2 ^ s) ((List.range (2 ^ s)).map fun k => N (2 ^ s * job + k) 0)).2 = N job s ∧
    (zigClimb Hn tn (H - s) s (idx >>> s)
      ((List.range (2 ^ (H - s))).map fun k => N (2 ^ (H - s) * tn + k) s)).2 = N tn H ∧
    (zigClimb Hn job s 0 (idx % 2 ^ s) ((List.range (2 ^ s)).map fun k => N (2 ^ s * job + k) 0)).1 ++
      (zigClimb Hn tn (H - s) s (idx >>> s)
        ((List.range (2 ^ (H - s))).map fun k => N (2 ^ (H - s) * tn + k) s)).1 =
      (List.range H).map fun h => N (((2 ^ H * tn + idx) >>> h) ^^^ 1) h := by
  have hpos : 0 < 2 ^ s := Nat.two_pow_pos s
  have hsplit := pow_split H s hs
  have hdiv : idx >>> s < 2 ^ (H - s) := by
    rw [Nat.shiftRight_eq_div_pow, Nat.div_lt_iff_lt_mul hpos, Nat.mul_comm, hsplit]; exact hidx
  obtain ⟨lroot, lauth⟩ := zigClimb_correct Hn N hN job s 0 (idx % 2 ^ s) _ (Nat.mod_lt _ hpos)
    (by simp) (fun j hj => map_range_get _ _ _ hj)
  obtain ⟨troot, tauth⟩ := zigClimb_correct Hn N hN tn (H - s) s (idx >>> s) _ hdiv
    (by simp) (fun j hj => map_range_get _ _ _ hj)
  have hleaf : 2 ^ s * job + idx % 2 ^ s = 2 ^ H * tn + idx := by
    rw [hjob, Nat.mul_add, ← Nat.mul_assoc, hsplit, Nat.shiftRight_eq_div_pow]
    have := Nat.div_add_mod idx (2 ^ s)
    omega
  have hhigh : ∀ h, (2 ^ (H - s) * tn + idx >>> s) >>> h = (2 ^ H * tn + idx) >>> (s + h) := by
    intro h
    rw [Nat.shiftRight_add, ← hleaf, ← hjob]
    congr 1
    simp only [Nat.shiftRight_eq_div_pow]
    rw [Nat.mul_add_div hpos, Nat.div_eq_of_lt (Nat.mod_lt _ hpos), Nat.add_zero]
  refine ⟨by rw [lroot, Nat.zero_add], by rw [troot]; congr 1; omega, ?_⟩
  rw [lauth, tauth, hleaf]
  have hr : List.range H = List.range s ++ (List.range (H - s)).map (fun x => s + x) := by
    rw [← List.range_add]; congr 1; omega
  rw [hr, List.map_append, List.map_map]
  congr 1
  · simp only [Nat.zero_add]
  · apply List.map_congr_left
    intro h _
    simp only [Function.comp_apply, hhigh]

/-- XMSS (tn = 0): the job split gives Algorithm 10's authentication path
and the tree root, for every subtree height s ≤ h'. -/
theorem xmss_split_auth (p : Params) (skSeed pkSeed : Bytes) (adrs : Adrs) (s idx : Nat)
    (hs : s ≤ p.hp) (hidx : idx < 2 ^ p.hp) :
    let N := fun i z => xmssNode p skSeed i z pkSeed adrs
    let Hn := fun z i m => H p pkSeed { adrs.setTypeAndClear TREE with word2 := z, word3 := i } m
    (zigClimb Hn 0 (p.hp - s) s (idx >>> s) ((List.range (2 ^ (p.hp - s))).map fun k => N k s)).2 =
        xmssNode p skSeed 0 p.hp pkSeed adrs ∧
      ((zigClimb Hn (idx >>> s) s 0 (idx % 2 ^ s)
          ((List.range (2 ^ s)).map fun k => N (2 ^ s * (idx >>> s) + k) 0)).1 ++
        (zigClimb Hn 0 (p.hp - s) s (idx >>> s) ((List.range (2 ^ (p.hp - s))).map fun k => N k s)).1).flatten =
        (List.range p.hp).flatMap fun j => xmssNode p skSeed ((idx / 2 ^ j) ^^^ 1) j pkSeed adrs := by
  intro N Hn
  have := split_auth Hn N (xmssNode_parent p skSeed pkSeed adrs) p.hp s 0 idx (idx >>> s) hs hidx
    (by simp)
  simp only [Nat.mul_zero, Nat.zero_add] at this
  obtain ⟨_, hroot, hauth⟩ := this
  refine ⟨hroot, ?_⟩
  rw [hauth]
  unfold List.flatMap
  congr 1
  apply List.map_congr_left
  intro j _
  simp only [Nat.shiftRight_eq_div_pow, N]

/-- FORS tree i (top node index i at height a): the job split gives
Algorithm 16's authentication path of leaf idx and Algorithm 15's root, for
every subtree height s. -/
theorem fors_split_auth (p : Params) (skSeed pkSeed : Bytes) (adrs : Adrs) (s i idx job : Nat)
    (hs : s ≤ p.a) (hidx : idx < 2 ^ p.a) (hjob : job = 2 ^ (p.a - s) * i + (idx >>> s)) :
    let N := fun i z => forsNode p skSeed i z pkSeed adrs
    let Hn := fun z i m => H p pkSeed { adrs with word2 := z, word3 := i } m
    (zigClimb Hn i (p.a - s) s (idx >>> s)
      ((List.range (2 ^ (p.a - s))).map fun k => N (2 ^ (p.a - s) * i + k) s)).2 =
        forsNode p skSeed i p.a pkSeed adrs ∧
    ((zigClimb Hn job s 0 (idx % 2 ^ s) ((List.range (2 ^ s)).map fun k => N (2 ^ s * job + k) 0)).1 ++
      (zigClimb Hn i (p.a - s) s (idx >>> s)
        ((List.range (2 ^ (p.a - s))).map fun k => N (2 ^ (p.a - s) * i + k) s)).1).flatten =
      (List.range p.a).flatMap fun j =>
        forsNode p skSeed (i * 2 ^ (p.a - j) + ((idx / 2 ^ j) ^^^ 1)) j pkSeed adrs := by
  intro N Hn
  obtain ⟨_, hroot, hauth⟩ := split_auth Hn N (forsNode_parent p skSeed pkSeed adrs) p.a s i idx job hs hidx hjob
  refine ⟨hroot, ?_⟩
  rw [hauth]
  unfold List.flatMap
  congr 1
  apply List.map_congr_left
  intro j hj
  rw [List.mem_range] at hj
  simp only [N]
  congr 1
  have hpos : 0 < 2 ^ j := Nat.two_pow_pos j
  have hsplit : 2 ^ p.a = 2 ^ j * 2 ^ (p.a - j) := by rw [← Nat.pow_add]; congr 1; omega
  have hdiv : (2 ^ p.a * i + idx) >>> j = 2 ^ (p.a - j) * i + idx / 2 ^ j := by
    rw [Nat.shiftRight_eq_div_pow, hsplit, Nat.mul_assoc, Nat.mul_add_div hpos]
  have hb : idx / 2 ^ j < 2 ^ (p.a - j) := by
    rw [Nat.div_lt_iff_lt_mul hpos, Nat.mul_comm, ← hsplit]; exact hidx
  rw [hdiv, xor_one_add _ _ _ (by omega) hb, Nat.mul_comm]

end Fastslhdsa
