import Spec.SlhDsa

/-!
# The PK.seed midstate and round prefix of src/slhdsa/hash.zig and kernels/

For the SHA-2 sets the first SHA-256 block of F, H, T_l and PRF is always
PK.seed ‖ toByte(0, 64 − n) (and the first SHA-512 block of H and T_l for
n = 24, 32 is PK.seed ‖ toByte(0, 128 − n)). The implementation compresses it
once per key (Hash.init: midstate_sha256, midstate_sha512) and continues
every call from that state with the length counted from the full message.
sha256_midstate and sha512_midstate prove this is SHA-256 / SHA-512 of the
whole message for every prefix block and every remainder.

The multi-lane kernels also precompute the first rounds of the next block
when its first message words are the same in every lane (the uniform ADRSc
words, engine.RoundsPrefix). rounds_prefix proves the 64 rounds split at any
r ≤ 16 into r rounds that read only the block's first r words and the rest.
-/

namespace Fastslhdsa
open Spec

theorem blockAt_zero_of_length {B P : Bytes} (n : Nat) (hB : B.length = n) :
    ((B ++ P).drop (n * 0)).take n = B := by
  simp [← hB]

theorem drop_prefix_succ {B P : Bytes} (n k : Nat) (hB : B.length = n) :
    (B ++ P).drop (n * (k + 1)) = P.drop (n * k) := by
  rw [Nat.mul_succ, Nat.add_comm, ← List.drop_drop, List.drop_left' hB]

theorem foldl_congr_mem {α β : Type} (f g : α → β → α) (l : List β) (a : α)
    (h : ∀ x b, b ∈ l → f x b = g x b) : l.foldl f a = l.foldl g a := by
  induction l generalizing a with
  | nil => rfl
  | cons b l ih =>
    simp only [List.foldl_cons]
    rw [h a b (by simp), ih]
    intro x c hc; exact h x c (by simp [hc])

/-- Folding a block function over the blocks of B ++ P, with B one block of
n bytes, is folding it over P from the state after B. -/
theorem fold_blocks_prefix {σ : Type} (n : Nat) (hn : 0 < n) (f : σ → Bytes → σ) (B P : Bytes)
    (hB : B.length = n) (s : σ) :
    (List.range ((B ++ P).length / n)).foldl (fun st k => f st (((B ++ P).drop (n * k)).take n)) s =
      (List.range (P.length / n)).foldl (fun st k => f st ((P.drop (n * k)).take n)) (f s B) := by
  have hlen : (B ++ P).length / n = P.length / n + 1 := by
    rw [List.length_append, hB, Nat.add_comm, Nat.add_div_right _ hn]
  rw [hlen, List.range_succ_eq_map, List.foldl_cons, List.foldl_map, blockAt_zero_of_length n hB]
  apply foldl_congr_mem
  intro x k _
  simp only [Nat.succ_eq_add_one]
  rw [drop_prefix_succ n k hB]

namespace SHA256
open Spec.SHA256

/-- Padding of a message that follows off bytes already compressed. -/
def padFrom (off : Nat) (m : Bytes) : Bytes :=
  m ++ [0x80#8] ++ List.replicate ((119 - (off + m.length) % 64) % 64) 0#8 ++ toByte (8 * (off + m.length)) 8

/-- Continue SHA-256 from chaining state st after off bytes, on m. -/
def finishFrom (st : List Word) (off : Nat) (m : Bytes) : Bytes :=
  let p := padFrom off m
  let st := (List.range (p.length / 64)).foldl (fun st k => compress st (blockAt p k)) st
  st.flatMap fun w => toByte w.toNat 4

theorem sha256_midstate (B m : Bytes) (hB : B.length = 64) :
    sha256 (B ++ m) = finishFrom (compress H0 B) 64 m := by
  have hpad : pad (B ++ m) = B ++ padFrom 64 m := by
    simp only [pad, padFrom, List.length_append, hB, List.append_assoc]
  unfold sha256 finishFrom
  simp only [blockAt]
  rw [hpad, fold_blocks_prefix 64 (by decide) compress B _ hB]

theorem repeat_prefix (n : Nat) (w : List Word) (t : Nat) (ht : t < w.length) :
    (Nat.repeat scheduleStep n w)[t]! = w[t]! := by
  induction n with
  | zero => rfl
  | succ n ih =>
    have hlen : ∀ m, w.length ≤ (Nat.repeat scheduleStep m w).length := by
      intro m; induction m with
      | zero => exact Nat.le_refl _
      | succ m ihm => simp only [Nat.repeat, scheduleStep, List.length_append]; omega
    simp only [Nat.repeat, scheduleStep]
    rw [List.getElem!_eq_getElem?_getD, List.getElem?_append_left (Nat.lt_of_lt_of_le ht (hlen n)),
      ← List.getElem!_eq_getElem?_getD, ih]

theorem blockWords_length (block : Bytes) : (blockWords block).length = 16 := by
  simp [blockWords]

/-- The first 16 schedule words are the block's words. -/
theorem schedule_prefix (block : Bytes) (t : Nat) (ht : t < 16) :
    (schedule block)[t]! = (blockWords block)[t]! :=
  repeat_prefix 48 _ t (by rw [blockWords_length]; exact ht)

/-- The 64 rounds split at r ≤ 16; the first r read only the block's first r words. -/
theorem rounds_prefix (block : Bytes) (s : State) (r : Nat) (hr : r ≤ 16) :
    (List.range 64).foldl (round (schedule block)) s =
      (List.range' r (64 - r)).foldl (round (schedule block))
        ((List.range r).foldl (round (blockWords block)) s) := by
  have hsplit : List.range 64 = List.range r ++ List.range' r (64 - r) := by
    rw [List.range_eq_range', List.range_eq_range']
    have := List.range'_append (s := 0) (m := r) (n := 64 - r) (step := 1)
    rw [Nat.zero_add, Nat.one_mul, Nat.add_sub_cancel' (by omega : r ≤ 64)] at this
    exact this.symm
  rw [hsplit, List.foldl_append]
  have hpre : (List.range r).foldl (round (schedule block)) s =
      (List.range r).foldl (round (blockWords block)) s := by
    apply foldl_congr_mem
    intro x t ht
    rw [List.mem_range] at ht
    simp only [round, schedule_prefix block t (by omega)]
  rw [hpre]

end SHA256

namespace SHA512
open Spec.SHA512

def padFrom (off : Nat) (m : Bytes) : Bytes :=
  m ++ [0x80#8] ++ List.replicate ((239 - (off + m.length) % 128) % 128) 0#8 ++ toByte (8 * (off + m.length)) 16

def finishFrom (st : List Word) (off : Nat) (m : Bytes) : Bytes :=
  let p := padFrom off m
  let st := (List.range (p.length / 128)).foldl (fun st k => compress st (blockAt p k)) st
  st.flatMap fun w => toByte w.toNat 8

theorem sha512_midstate (B m : Bytes) (hB : B.length = 128) :
    sha512 (B ++ m) = finishFrom (compress H0 B) 128 m := by
  have hpad : pad (B ++ m) = B ++ padFrom 128 m := by
    simp only [pad, padFrom, List.length_append, hB, List.append_assoc]
  unfold sha512 finishFrom
  simp only [blockAt]
  rw [hpad, fold_blocks_prefix 128 (by decide) compress B _ hB]

end SHA512

/-- F, PRF (and H, T_l for n = 16) of the SHA-2 sets continue from the
PK.seed midstate. -/
theorem F_midstate (p : Params) (hp : p.family = .sha2) (hn : p.n ≤ 64) (pkSeed : Bytes)
    (hs : pkSeed.length = p.n) (adrs : Adrs) (msg : Bytes) :
    F p pkSeed adrs msg =
      (SHA256.finishFrom (SHA256.compress SHA256.H0 (pkSeed ++ toByte 0 (64 - p.n))) 64
        (adrs.compress ++ msg)).take p.n := by
  have hB : (pkSeed ++ toByte 0 (64 - p.n)).length = 64 := by simp [toByte, hs]; omega
  simp only [F, hp, List.append_assoc]
  rw [← List.append_assoc pkSeed, SHA256.sha256_midstate _ _ hB]

/-- H and T_l of the SHA-2 sets with n = 24, 32 continue from the SHA-512 midstate. -/
theorem H_midstate512 (p : Params) (hp : p.family = .sha2) (hn16 : p.n ≠ 16) (hn : p.n ≤ 128)
    (pkSeed : Bytes) (hs : pkSeed.length = p.n) (adrs : Adrs) (msg : Bytes) :
    H p pkSeed adrs msg =
      (SHA512.finishFrom (SHA512.compress SHA512.H0 (pkSeed ++ toByte 0 (128 - p.n))) 128
        (adrs.compress ++ msg)).take p.n := by
  have hB : (pkSeed ++ toByte 0 (128 - p.n)).length = 128 := by simp [toByte, hs]; omega
  simp only [H, hp, hn16, ite_false, List.append_assoc]
  rw [← List.append_assoc pkSeed, SHA512.sha512_midstate _ _ hB]

end Fastslhdsa
