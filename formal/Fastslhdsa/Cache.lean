import Spec.Correctness

/-!
# Signing from a key cache (src/slhdsa/cache.zig, schedule.zig)

KeyCache(p, cached_layers, lowest_height) stores, for each of the top cached
layers, every XMSS tree's nodes at heights lowest_height..h', and for every
leaf of the layers above the lowest cached one the WOTS+ signature of the
root of the tree below it. Signing computes the fresh layers, one WOTS+
signature of the top fresh root (at the lowest cached layer), the nodes
below lowest_height of the signing leaf's subtree in each cached layer, and
copies the rest.

Valid c says what a correctly built cache holds (the build computes exactly
these values; that the build does so is a separate statement about
cache.zig's build, here an assumption, which the build's own checks and the
tests back). cached_htSign_eq: under Valid, signing from the cache gives
FIPS 205's hypertree signature (Algorithm 12) for every message, index and
cache depth: cached top layers equal recomputation.
-/

namespace Fastslhdsa
open Spec

structure Cache where
  /-- node layer tree height index -/
  node : Nat → Nat → Nat → Nat → Bytes
  /-- WOTS+ signature at (layer, tree, leaf) of the root of the tree below -/
  wots : Nat → Nat → Nat → Bytes

def layerAdrs (layer tree : Nat) : Adrs := { Adrs.zero with layer := layer, tree := tree }

def wotsAdrs (layer tree leaf : Nat) : Adrs :=
  { (layerAdrs layer tree).setTypeAndClear WOTS_HASH with keypair := leaf }

/-- What a correctly built cache with lowest cached layer lowest and lowest
stored height low holds. -/
structure Cache.Valid (p : Params) (skSeed pkSeed : Bytes) (lowest low : Nat) (c : Cache) : Prop where
  node : ∀ layer tree z i, lowest ≤ layer → low ≤ z →
    c.node layer tree z i = xmssNode p skSeed i z pkSeed (layerAdrs layer tree)
  wots : ∀ layer tree leaf, lowest < layer →
    c.wots layer tree leaf =
      wotsSign p (xmssNode p skSeed 0 p.hp pkSeed (layerAdrs (layer - 1) (tree * 2 ^ p.hp + leaf)))
        skSeed pkSeed (wotsAdrs layer tree leaf)

/-- One cached layer's XMSS signature: the WOTS+ part is computed (lowest
cached layer, signing the top fresh root) or read; the authentication nodes
are read at heights from low up and recomputed below. -/
def cachedXmssSign (p : Params) (skSeed pkSeed : Bytes) (lowest low : Nat) (c : Cache)
    (layer tree leaf : Nat) (root : Bytes) : Bytes :=
  (if layer = lowest then wotsSign p root skSeed pkSeed (wotsAdrs layer tree leaf)
   else c.wots layer tree leaf) ++
  (List.range p.hp).flatMap fun z =>
    if low ≤ z then c.node layer tree z ((leaf / 2 ^ z) ^^^ 1)
    else xmssNode p skSeed ((leaf / 2 ^ z) ^^^ 1) z pkSeed (layerAdrs layer tree)

/-- One layer of cached signing: fresh layers as Algorithm 12, cached layers
from the cache, with the cached tree root as the next layer's message. -/
def cachedLayer (p : Params) (skSeed pkSeed : Bytes) (lowest low : Nat) (c : Cache)
    (st : Bytes × Bytes × Nat × Nat) (j : Nat) : Bytes × Bytes × Nat × Nat :=
  if j < lowest then htLayer p skSeed pkSeed st j
  else
    let (sig, root, tree, leaf) := st
    (sig ++ cachedXmssSign p skSeed pkSeed lowest low c j tree leaf root,
     xmssNode p skSeed 0 p.hp pkSeed (layerAdrs j tree), tree >>> p.hp, tree % 2 ^ p.hp)

def cachedHtSign (p : Params) (msg skSeed pkSeed : Bytes) (t l lowest low : Nat) (c : Cache) : Bytes :=
  ((List.range p.d).foldl (cachedLayer p skSeed pkSeed lowest low c) ([], msg, t, l)).1

theorem xmssSign_split (p : Params) (M skSeed pkSeed : Bytes) (leaf : Nat) (layer tree : Nat) :
    xmssSign p M skSeed leaf pkSeed (layerAdrs layer tree) =
      wotsSign p M skSeed pkSeed (wotsAdrs layer tree leaf) ++
        (List.range p.hp).flatMap fun z => xmssNode p skSeed ((leaf / 2 ^ z) ^^^ 1) z pkSeed (layerAdrs layer tree) := by
  simp only [xmssSign, wotsAdrs]

theorem layerAdrs_eq (layer tree : Nat) : ({ Adrs.zero with layer := layer, tree := tree } : Adrs) = layerAdrs layer tree := rfl

/-- Signing from a valid cache is FIPS 205's hypertree signature. -/
theorem cached_htSign_eq (p : Params) (hv : p.Valid) (msg skSeed pkSeed : Bytes) (t l lowest low : Nat)
    (c : Cache) (hc : c.Valid p skSeed pkSeed lowest low) (hl : l < 2 ^ p.hp) (hlow : 0 < lowest) :
    cachedHtSign p msg skSeed pkSeed t l lowest low c = htSign p msg skSeed pkSeed t l := by
  rw [htSign_eq, cachedHtSign]
  suffices H : ∀ n, n ≤ p.d →
      (List.range n).foldl (cachedLayer p skSeed pkSeed lowest low c) ([], msg, t, l) =
        (List.range n).foldl (htLayer p skSeed pkSeed) ([], msg, t, l) ∧
      ((List.range n).foldl (htLayer p skSeed pkSeed) ([], msg, t, l)).2.2.2 < 2 ^ p.hp ∧
      (0 < n → ∃ prev, ((List.range n).foldl (htLayer p skSeed pkSeed) ([], msg, t, l)).2.1 =
        xmssNode p skSeed 0 p.hp pkSeed (layerAdrs (n - 1) prev) ∧
        ((List.range n).foldl (htLayer p skSeed pkSeed) ([], msg, t, l)).2.2.1 = prev >>> p.hp ∧
        ((List.range n).foldl (htLayer p skSeed pkSeed) ([], msg, t, l)).2.2.2 = prev % 2 ^ p.hp) by
    rw [(H p.d (Nat.le_refl _)).1]
  intro n
  induction n with
  | zero => intro _; exact ⟨rfl, hl, fun h => absurd h (Nat.lt_irrefl 0)⟩
  | succ n ih =>
    intro hn
    obtain ⟨heq, hleaf, hprev⟩ := ih (by omega)
    rw [List.range_succ, List.foldl_append, List.foldl_append, heq]
    generalize hS : List.foldl (htLayer p skSeed pkSeed) ([], msg, t, l) (List.range n) = S at hleaf hprev
    obtain ⟨sig, root, tree, leaf⟩ := S
    simp only at hleaf hprev
    have hstep : htLayer p skSeed pkSeed (sig, root, tree, leaf) n =
        (sig ++ xmssSign p root skSeed leaf pkSeed (layerAdrs n tree),
         xmssNode p skSeed 0 p.hp pkSeed (layerAdrs n tree), tree >>> p.hp, tree % 2 ^ p.hp) := by
      simp only [htLayer, layerAdrs_eq]
      rw [xmss_correct p hv _ _ _ _ _ hleaf]
    simp only [List.foldl_cons, List.foldl_nil]
    refine ⟨?_, ?_, ?_⟩
    · rw [cachedLayer]
      split
      · rfl
      · rename_i hge
        rw [hstep, xmssSign_split, cachedXmssSign]
        simp only [Prod.mk.injEq, and_true]
        congr 1
        congr 1
        · split
          · rename_i heq'; subst heq'; rfl
          · rename_i hne
            obtain ⟨prev, hroot, htree, hleaf'⟩ := hprev (by omega)
            have e : (prev >>> p.hp) * 2 ^ p.hp + prev % 2 ^ p.hp = prev := by
              rw [Nat.shiftRight_eq_div_pow, Nat.mul_comm]; exact Nat.div_add_mod _ _
            rw [hc.wots n tree leaf (by omega), hroot, htree, hleaf', e]
        · unfold List.flatMap
          congr 1
          apply List.map_congr_left
          intro z _
          split
          · rename_i hz; exact hc.node n tree z _ (by omega) hz
          · rfl
    · rw [hstep]; exact Nat.mod_lt _ (Nat.two_pow_pos _)
    · intro _
      rw [hstep]
      exact ⟨tree, rfl, rfl, rfl⟩

end Fastslhdsa
