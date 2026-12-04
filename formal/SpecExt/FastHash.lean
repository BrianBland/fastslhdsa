import Spec.Sha256
import Spec.Sha512
import Spec.Shake256

/-!
# Faster compiled code for the specification's hash functions

The vendored specification computes SHA-256, SHA-512 and Keccak-f[1600] over
lists and Nat-backed bit vectors: indexing the message schedule is linear
and every 64-bit word above 2^63 is a big number. That makes the executable
specification too slow to sign with the "s" parameter sets.

Each definition here is a faster formulation of a specification function
(arrays instead of lists, UInt64 machine words instead of BitVec 64), and
each csimp theorem proves it equal to the specification function. The
compiler then uses the fast definition in code compiled after this module,
so the executables built from the specification (ACVP runner, oracle,
vector generator) run the fast code, and the proofs about the specification
are unchanged: the kernel sees these definitions only in the equality
proofs. Trusted: the Lean compiler, as for any compiled Lean code.
-/

namespace Spec

theorem list_getElem!_toArray {α} [Inhabited α] (l : List α) (i : Nat) : l.toArray[i]! = l[i]! := by
  rw [← Array.getElem!_toList]

namespace SHA256

def KA : Array Word := K.toArray

def scheduleStepA (w : Array Word) : Array Word :=
  let t := w.size
  w.push (ssig1 w[t - 2]! + w[t - 7]! + ssig0 w[t - 15]! + w[t - 16]!)

def scheduleA (block : Bytes) : Array Word :=
  Nat.repeat scheduleStepA 48 (blockWords block).toArray

theorem scheduleStepA_toList (w : Array Word) : (scheduleStepA w).toList = scheduleStep w.toList := by
  simp only [scheduleStepA, scheduleStep, Array.toList_push, Array.length_toList, Array.getElem!_toList]

theorem repeat_scheduleStepA (n : Nat) (w : Array Word) :
    (Nat.repeat scheduleStepA n w).toList = Nat.repeat scheduleStep n w.toList := by
  induction n with
  | zero => rfl
  | succ n ih => simp only [Nat.repeat, scheduleStepA_toList, ih]

theorem scheduleA_toList (block : Bytes) : (scheduleA block).toList = schedule block := by
  simp [scheduleA, schedule, repeat_scheduleStepA]

def roundA (w : Array Word) (s : State) (t : Nat) : State :=
  let (a, b, c, d, e, f, g, h) := s
  let t1 := h + bsig1 e + ch e f g + KA[t]! + w[t]!
  let t2 := bsig0 a + maj a b c
  (t1 + t2, a, b, c, d + t1, e, f, g)

theorem round_toList (w : Array Word) : round w.toList = roundA w := by
  funext s t
  simp only [round, roundA, KA, list_getElem!_toArray, Array.getElem!_toList]

def compressA (st : List Word) (block : Bytes) : List Word :=
  let w := scheduleA block
  let (a, b, c, d, e, f, g, h) :=
    (List.range 64).foldl (roundA w) (st[0]!, st[1]!, st[2]!, st[3]!, st[4]!, st[5]!, st[6]!, st[7]!)
  [st[0]! + a, st[1]! + b, st[2]! + c, st[3]! + d, st[4]! + e, st[5]! + f, st[6]! + g, st[7]! + h]

theorem compress_eq_compressA : @compress = @compressA := by
  funext st block
  simp only [compress, compressA, ← scheduleA_toList, round_toList]

def sha256Fast (m : Bytes) : Bytes :=
  let p := pad m
  let st := (List.range (p.length / 64)).foldl (fun st k => compressA st (blockAt p k)) H0
  st.flatMap fun w => toByte w.toNat 4

theorem sha256_eq_fast : @sha256 = @sha256Fast := by
  funext m
  simp only [sha256, sha256Fast, compress_eq_compressA]

end SHA256


namespace SHA256

abbrev U := UInt32

def rotr (x : U) (k : UInt32) : U := (x >>> k) ||| (x <<< (32 - k))

def chU (x y z : U) : U := (x &&& y) ^^^ (~~~x &&& z)
def majU (x y z : U) : U := (x &&& y) ^^^ (x &&& z) ^^^ (y &&& z)
def bsig0U (x : U) : U := rotr x 2 ^^^ rotr x 13 ^^^ rotr x 22
def bsig1U (x : U) : U := rotr x 6 ^^^ rotr x 11 ^^^ rotr x 25
def ssig0U (x : U) : U := rotr x 7 ^^^ rotr x 18 ^^^ (x >>> 3)
def ssig1U (x : U) : U := rotr x 17 ^^^ rotr x 19 ^^^ (x >>> 10)

theorem rotr_toBitVec (x : U) (k : Nat) (hk : 0 < k) (hk' : k < 32) :
    (rotr x (UInt32.ofNat k)).toBitVec = x.toBitVec.rotateRight k := by
  simp only [rotr, UInt32.toBitVec_or, UInt32.toBitVec_shiftRight, UInt32.toBitVec_shiftLeft,
    BitVec.rotateRight, BitVec.rotateRightAux]
  have h1 : (UInt32.ofNat k).toBitVec % 32 = BitVec.ofNat 32 k := by
    apply BitVec.eq_of_toNat_eq; simp; omega
  have h2 : (32 - UInt32.ofNat k).toBitVec % 32 = BitVec.ofNat 32 (32 - k) := by
    apply BitVec.eq_of_toNat_eq
    simp [UInt32.toBitVec_sub]
    omega
  rw [h1, h2, Nat.mod_eq_of_lt hk']
  simp [BitVec.shiftLeft_eq', BitVec.ushiftRight_eq']
  rw [Nat.mod_eq_of_lt (by omega : k < 4294967296),
    Nat.mod_eq_of_lt (by omega : 32 - k < 4294967296)]

theorem ofNat_lit (k : Nat) : (OfNat.ofNat k : UInt32) = UInt32.ofNat k := rfl

theorem shr_toBitVec (x : U) (k : Nat) (hk' : k < 32) :
    (x >>> UInt32.ofNat k).toBitVec = x.toBitVec >>> k := by
  simp only [UInt32.toBitVec_shiftRight]
  have h1 : (UInt32.ofNat k).toBitVec % 32 = BitVec.ofNat 32 k := by
    apply BitVec.eq_of_toNat_eq; simp; omega
  rw [h1]; simp [BitVec.ushiftRight_eq']; rw [Nat.mod_eq_of_lt (by omega)]

theorem ch_toBitVec (x y z : U) : (chU x y z).toBitVec = ch x.toBitVec y.toBitVec z.toBitVec := by
  simp [chU, ch]
theorem maj_toBitVec (x y z : U) : (majU x y z).toBitVec = maj x.toBitVec y.toBitVec z.toBitVec := by
  simp [majU, maj]
theorem bsig0_toBitVec (x : U) : (bsig0U x).toBitVec = bsig0 x.toBitVec := by
  simp only [bsig0U, bsig0, UInt32.toBitVec_xor, ofNat_lit, rotr_toBitVec x 2 (by decide) (by decide),
    rotr_toBitVec x 13 (by decide) (by decide), rotr_toBitVec x 22 (by decide) (by decide)]
theorem bsig1_toBitVec (x : U) : (bsig1U x).toBitVec = bsig1 x.toBitVec := by
  simp only [bsig1U, bsig1, UInt32.toBitVec_xor, ofNat_lit, rotr_toBitVec x 6 (by decide) (by decide),
    rotr_toBitVec x 11 (by decide) (by decide), rotr_toBitVec x 25 (by decide) (by decide)]
theorem ssig0_toBitVec (x : U) : (ssig0U x).toBitVec = ssig0 x.toBitVec := by
  simp only [ssig0U, ssig0, UInt32.toBitVec_xor, ofNat_lit, rotr_toBitVec x 7 (by decide) (by decide),
    rotr_toBitVec x 18 (by decide) (by decide), shr_toBitVec x 3 (by decide)]
theorem ssig1_toBitVec (x : U) : (ssig1U x).toBitVec = ssig1 x.toBitVec := by
  simp only [ssig1U, ssig1, UInt32.toBitVec_xor, ofNat_lit, rotr_toBitVec x 17 (by decide) (by decide),
    rotr_toBitVec x 19 (by decide) (by decide), shr_toBitVec x 10 (by decide)]

def KU : Array U := (K.map UInt32.ofBitVec).toArray

def scheduleStepU (w : Array U) : Array U :=
  let t := w.size
  w.push (ssig1U w[t - 2]! + w[t - 7]! + ssig0U w[t - 15]! + w[t - 16]!)

def scheduleU (block : Bytes) : Array U :=
  Nat.repeat scheduleStepU 48 ((blockWords block).map UInt32.ofBitVec).toArray

theorem getElem!_map_toBitVec (w : Array U) (i : Nat) :
    (w.toList.map UInt32.toBitVec)[i]! = w[i]!.toBitVec := by
  rw [← Array.getElem!_toList]
  simp only [List.getElem!_eq_getElem?_getD, List.getElem?_map]
  cases w.toList[i]? <;> rfl

theorem scheduleStepU_toList (w : Array U) :
    (scheduleStepU w).toList.map UInt32.toBitVec = scheduleStep (w.toList.map UInt32.toBitVec) := by
  simp only [scheduleStepU, scheduleStep, Array.toList_push, List.map_append, List.map_cons,
    List.map_nil, List.length_map, Array.length_toList, getElem!_map_toBitVec,
    UInt32.toBitVec_add, ssig0_toBitVec, ssig1_toBitVec]

theorem repeat_scheduleStepU (n : Nat) (w : Array U) :
    (Nat.repeat scheduleStepU n w).toList.map UInt32.toBitVec =
      Nat.repeat scheduleStep n (w.toList.map UInt32.toBitVec) := by
  induction n with
  | zero => rfl
  | succ n ih => simp only [Nat.repeat, scheduleStepU_toList, ih]

theorem scheduleU_toList (block : Bytes) :
    (scheduleU block).toList.map UInt32.toBitVec = schedule block := by
  simp only [scheduleU, schedule, repeat_scheduleStepU]
  congr 1

abbrev StateU := U × U × U × U × U × U × U × U

def toState (s : StateU) : State :=
  let (a, b, c, d, e, f, g, h) := s
  (a.toBitVec, b.toBitVec, c.toBitVec, d.toBitVec, e.toBitVec, f.toBitVec, g.toBitVec, h.toBitVec)

def roundU (w : Array U) (s : StateU) (t : Nat) : StateU :=
  let (a, b, c, d, e, f, g, h) := s
  let t1 := h + bsig1U e + chU e f g + KU[t]! + w[t]!
  let t2 := bsig0U a + majU a b c
  (t1 + t2, a, b, c, d + t1, e, f, g)

theorem KU_getElem (t : Nat) : KU[t]!.toBitVec = K[t]! := by
  rw [KU, list_getElem!_toArray]
  simp only [List.getElem!_eq_getElem?_getD, List.getElem?_map]
  cases K[t]? <;> rfl

theorem roundU_toState (w : Array U) (s : StateU) (t : Nat) :
    toState (roundU w s t) = round (w.toList.map UInt32.toBitVec) (toState s) t := by
  obtain ⟨a, b, c, d, e, f, g, h⟩ := s
  simp only [roundU, toState, round, getElem!_map_toBitVec, KU_getElem, UInt32.toBitVec_add,
    bsig0_toBitVec, bsig1_toBitVec, ch_toBitVec, maj_toBitVec]

def compressU (st : List Word) (block : Bytes) : List Word :=
  let w := scheduleU block
  let s0 : StateU := (UInt32.ofBitVec st[0]!, UInt32.ofBitVec st[1]!, UInt32.ofBitVec st[2]!,
    UInt32.ofBitVec st[3]!, UInt32.ofBitVec st[4]!, UInt32.ofBitVec st[5]!, UInt32.ofBitVec st[6]!,
    UInt32.ofBitVec st[7]!)
  let (a, b, c, d, e, f, g, h) := toState ((List.range 64).foldl (roundU w) s0)
  [st[0]! + a, st[1]! + b, st[2]! + c, st[3]! + d, st[4]! + e, st[5]! + f, st[6]! + g, st[7]! + h]

@[csimp] theorem compress_eq_compressU : @compress = @compressU := by
  funext st block
  have key := List.foldl_hom toState (l := List.range 64)
    (init := (UInt32.ofBitVec st[0]!, UInt32.ofBitVec st[1]!, UInt32.ofBitVec st[2]!,
      UInt32.ofBitVec st[3]!, UInt32.ofBitVec st[4]!, UInt32.ofBitVec st[5]!, UInt32.ofBitVec st[6]!,
      UInt32.ofBitVec st[7]!))
    (fun x y => (roundU_toState (scheduleU block) x y).symm)
  have h0 : toState (UInt32.ofBitVec st[0]!, UInt32.ofBitVec st[1]!, UInt32.ofBitVec st[2]!,
      UInt32.ofBitVec st[3]!, UInt32.ofBitVec st[4]!, UInt32.ofBitVec st[5]!, UInt32.ofBitVec st[6]!,
      UInt32.ofBitVec st[7]!) = (st[0]!, st[1]!, st[2]!, st[3]!, st[4]!, st[5]!, st[6]!, st[7]!) := rfl
  rw [scheduleU_toList, h0] at key
  simp only [compress, compressU, ← key]

def sha256FastU (m : Bytes) : Bytes :=
  let p := pad m
  let st := (List.range (p.length / 64)).foldl (fun st k => compressU st (blockAt p k)) H0
  st.flatMap fun w => toByte w.toNat 4

@[csimp] theorem sha256_eq_fastU : @sha256 = @sha256FastU := by
  funext m
  simp only [sha256, sha256FastU, compress_eq_compressU]

end SHA256

namespace SHA512

abbrev U := UInt64

def rotr (x : U) (k : UInt64) : U := (x >>> k) ||| (x <<< (64 - k))

def chU (x y z : U) : U := (x &&& y) ^^^ (~~~x &&& z)
def majU (x y z : U) : U := (x &&& y) ^^^ (x &&& z) ^^^ (y &&& z)
def bsig0U (x : U) : U := rotr x 28 ^^^ rotr x 34 ^^^ rotr x 39
def bsig1U (x : U) : U := rotr x 14 ^^^ rotr x 18 ^^^ rotr x 41
def ssig0U (x : U) : U := rotr x 1 ^^^ rotr x 8 ^^^ (x >>> 7)
def ssig1U (x : U) : U := rotr x 19 ^^^ rotr x 61 ^^^ (x >>> 6)

theorem rotr_toBitVec (x : U) (k : Nat) (hk : 0 < k) (hk' : k < 64) :
    (rotr x (UInt64.ofNat k)).toBitVec = x.toBitVec.rotateRight k := by
  simp only [rotr, UInt64.toBitVec_or, UInt64.toBitVec_shiftRight, UInt64.toBitVec_shiftLeft,
    BitVec.rotateRight, BitVec.rotateRightAux]
  have h1 : (UInt64.ofNat k).toBitVec % 64 = BitVec.ofNat 64 k := by
    apply BitVec.eq_of_toNat_eq; simp; omega
  have h2 : (64 - UInt64.ofNat k).toBitVec % 64 = BitVec.ofNat 64 (64 - k) := by
    apply BitVec.eq_of_toNat_eq
    simp [UInt64.toBitVec_sub]
    omega
  rw [h1, h2, Nat.mod_eq_of_lt hk']
  simp [BitVec.shiftLeft_eq', BitVec.ushiftRight_eq']
  rw [Nat.mod_eq_of_lt (by omega : k < 18446744073709551616),
    Nat.mod_eq_of_lt (by omega : 64 - k < 18446744073709551616)]

theorem ofNat_lit (k : Nat) : (OfNat.ofNat k : UInt64) = UInt64.ofNat k := rfl

theorem shr_toBitVec (x : U) (k : Nat) (hk' : k < 64) :
    (x >>> UInt64.ofNat k).toBitVec = x.toBitVec >>> k := by
  simp only [UInt64.toBitVec_shiftRight]
  have h1 : (UInt64.ofNat k).toBitVec % 64 = BitVec.ofNat 64 k := by
    apply BitVec.eq_of_toNat_eq; simp; omega
  rw [h1]; simp [BitVec.ushiftRight_eq']; rw [Nat.mod_eq_of_lt (by omega)]

theorem ch_toBitVec (x y z : U) : (chU x y z).toBitVec = ch x.toBitVec y.toBitVec z.toBitVec := by
  simp [chU, ch]
theorem maj_toBitVec (x y z : U) : (majU x y z).toBitVec = maj x.toBitVec y.toBitVec z.toBitVec := by
  simp [majU, maj]
theorem bsig0_toBitVec (x : U) : (bsig0U x).toBitVec = bsig0 x.toBitVec := by
  simp only [bsig0U, bsig0, UInt64.toBitVec_xor, ofNat_lit, rotr_toBitVec x 28 (by decide) (by decide),
    rotr_toBitVec x 34 (by decide) (by decide), rotr_toBitVec x 39 (by decide) (by decide)]
theorem bsig1_toBitVec (x : U) : (bsig1U x).toBitVec = bsig1 x.toBitVec := by
  simp only [bsig1U, bsig1, UInt64.toBitVec_xor, ofNat_lit, rotr_toBitVec x 14 (by decide) (by decide),
    rotr_toBitVec x 18 (by decide) (by decide), rotr_toBitVec x 41 (by decide) (by decide)]
theorem ssig0_toBitVec (x : U) : (ssig0U x).toBitVec = ssig0 x.toBitVec := by
  simp only [ssig0U, ssig0, UInt64.toBitVec_xor, ofNat_lit, rotr_toBitVec x 1 (by decide) (by decide),
    rotr_toBitVec x 8 (by decide) (by decide), shr_toBitVec x 7 (by decide)]
theorem ssig1_toBitVec (x : U) : (ssig1U x).toBitVec = ssig1 x.toBitVec := by
  simp only [ssig1U, ssig1, UInt64.toBitVec_xor, ofNat_lit, rotr_toBitVec x 19 (by decide) (by decide),
    rotr_toBitVec x 61 (by decide) (by decide), shr_toBitVec x 6 (by decide)]

def KU : Array U := (K.map UInt64.ofBitVec).toArray

def scheduleStepU (w : Array U) : Array U :=
  let t := w.size
  w.push (ssig1U w[t - 2]! + w[t - 7]! + ssig0U w[t - 15]! + w[t - 16]!)

def scheduleU (block : Bytes) : Array U :=
  Nat.repeat scheduleStepU 64 ((blockWords block).map UInt64.ofBitVec).toArray

theorem getElem!_map_toBitVec (w : Array U) (i : Nat) :
    (w.toList.map UInt64.toBitVec)[i]! = w[i]!.toBitVec := by
  rw [← Array.getElem!_toList]
  simp only [List.getElem!_eq_getElem?_getD, List.getElem?_map]
  cases w.toList[i]? <;> rfl

theorem scheduleStepU_toList (w : Array U) :
    (scheduleStepU w).toList.map UInt64.toBitVec = scheduleStep (w.toList.map UInt64.toBitVec) := by
  simp only [scheduleStepU, scheduleStep, Array.toList_push, List.map_append, List.map_cons,
    List.map_nil, List.length_map, Array.length_toList, getElem!_map_toBitVec,
    UInt64.toBitVec_add, ssig0_toBitVec, ssig1_toBitVec]

theorem repeat_scheduleStepU (n : Nat) (w : Array U) :
    (Nat.repeat scheduleStepU n w).toList.map UInt64.toBitVec =
      Nat.repeat scheduleStep n (w.toList.map UInt64.toBitVec) := by
  induction n with
  | zero => rfl
  | succ n ih => simp only [Nat.repeat, scheduleStepU_toList, ih]

theorem scheduleU_toList (block : Bytes) :
    (scheduleU block).toList.map UInt64.toBitVec = schedule block := by
  simp only [scheduleU, schedule, repeat_scheduleStepU]
  congr 1

abbrev StateU := U × U × U × U × U × U × U × U

def toState (s : StateU) : State :=
  let (a, b, c, d, e, f, g, h) := s
  (a.toBitVec, b.toBitVec, c.toBitVec, d.toBitVec, e.toBitVec, f.toBitVec, g.toBitVec, h.toBitVec)

def roundU (w : Array U) (s : StateU) (t : Nat) : StateU :=
  let (a, b, c, d, e, f, g, h) := s
  let t1 := h + bsig1U e + chU e f g + KU[t]! + w[t]!
  let t2 := bsig0U a + majU a b c
  (t1 + t2, a, b, c, d + t1, e, f, g)

theorem KU_getElem (t : Nat) : KU[t]!.toBitVec = K[t]! := by
  rw [KU, list_getElem!_toArray]
  simp only [List.getElem!_eq_getElem?_getD, List.getElem?_map]
  cases K[t]? <;> rfl

theorem roundU_toState (w : Array U) (s : StateU) (t : Nat) :
    toState (roundU w s t) = round (w.toList.map UInt64.toBitVec) (toState s) t := by
  obtain ⟨a, b, c, d, e, f, g, h⟩ := s
  simp only [roundU, toState, round, getElem!_map_toBitVec, KU_getElem, UInt64.toBitVec_add,
    bsig0_toBitVec, bsig1_toBitVec, ch_toBitVec, maj_toBitVec]

def compressU (st : List Word) (block : Bytes) : List Word :=
  let w := scheduleU block
  let s0 : StateU := (UInt64.ofBitVec st[0]!, UInt64.ofBitVec st[1]!, UInt64.ofBitVec st[2]!,
    UInt64.ofBitVec st[3]!, UInt64.ofBitVec st[4]!, UInt64.ofBitVec st[5]!, UInt64.ofBitVec st[6]!,
    UInt64.ofBitVec st[7]!)
  let (a, b, c, d, e, f, g, h) := toState ((List.range 80).foldl (roundU w) s0)
  [st[0]! + a, st[1]! + b, st[2]! + c, st[3]! + d, st[4]! + e, st[5]! + f, st[6]! + g, st[7]! + h]

@[csimp] theorem compress_eq_compressU : @compress = @compressU := by
  funext st block
  have key := List.foldl_hom toState (l := List.range 80)
    (init := (UInt64.ofBitVec st[0]!, UInt64.ofBitVec st[1]!, UInt64.ofBitVec st[2]!,
      UInt64.ofBitVec st[3]!, UInt64.ofBitVec st[4]!, UInt64.ofBitVec st[5]!, UInt64.ofBitVec st[6]!,
      UInt64.ofBitVec st[7]!))
    (fun x y => (roundU_toState (scheduleU block) x y).symm)
  have h0 : toState (UInt64.ofBitVec st[0]!, UInt64.ofBitVec st[1]!, UInt64.ofBitVec st[2]!,
      UInt64.ofBitVec st[3]!, UInt64.ofBitVec st[4]!, UInt64.ofBitVec st[5]!, UInt64.ofBitVec st[6]!,
      UInt64.ofBitVec st[7]!) = (st[0]!, st[1]!, st[2]!, st[3]!, st[4]!, st[5]!, st[6]!, st[7]!) := rfl
  rw [scheduleU_toList, h0] at key
  simp only [compress, compressU, ← key]

def sha512Fast (m : Bytes) : Bytes :=
  let p := pad m
  let st := (List.range (p.length / 128)).foldl (fun st k => compressU st (blockAt p k)) H0
  st.flatMap fun w => toByte w.toNat 8

@[csimp] theorem sha512_eq_fast : @sha512 = @sha512Fast := by
  funext m
  simp only [sha512, sha512Fast, compress_eq_compressU]

end SHA512


namespace Keccak

/-- The specification state as machine words. -/
def M (a : State) : Array UInt64 := a.map UInt64.ofBitVec

theorem M_get (a : State) (i : Nat) : (M a)[i]! = UInt64.ofBitVec a[i]! := by
  rw [M, ← Array.getElem!_toList, ← Array.getElem!_toList, Array.toList_map]
  simp only [List.getElem!_eq_getElem?_getD, List.getElem?_map]
  cases a.toList[i]? <;> rfl

def rotlU (x : UInt64) (r : Nat) : UInt64 :=
  let r := r % 64
  (x <<< UInt64.ofNat r) ||| (x >>> UInt64.ofNat (64 - r))

theorem rotlU_ofBitVec (x : Lane) (r : Nat) :
    rotlU (UInt64.ofBitVec x) r = UInt64.ofBitVec (x.rotateLeft r) := by
  apply UInt64.toBitVec_inj.mp
  simp only [rotlU, UInt64.toBitVec_or, UInt64.toBitVec_shiftRight, UInt64.toBitVec_shiftLeft,
    BitVec.rotateLeft, BitVec.rotateLeftAux]
  have hr : r % 64 < 64 := Nat.mod_lt _ (by decide)
  have h1 : (UInt64.ofNat (r % 64)).toBitVec % 64 = BitVec.ofNat 64 (r % 64) := by
    apply BitVec.eq_of_toNat_eq; simp; omega
  have h2 : (UInt64.ofNat (64 - r % 64)).toBitVec % 64 = BitVec.ofNat 64 ((64 - r % 64) % 64) := by
    apply BitVec.eq_of_toNat_eq; simp; omega
  rw [h1, h2]
  simp only [BitVec.shiftLeft_eq', BitVec.ushiftRight_eq', BitVec.toNat_ofNat]
  rw [Nat.mod_eq_of_lt (by omega : r % 64 < 2 ^ 64),
    Nat.mod_eq_of_lt (by omega : (64 - r % 64) % 64 < 2 ^ 64)]
  by_cases h0 : r % 64 = 0
  · rw [h0]
    have hz : x >>> 64 = 0#64 := by
      apply BitVec.eq_of_toNat_eq
      simp only [BitVec.toNat_ushiftRight, Nat.shiftRight_eq_div_pow, BitVec.toNat_ofNat]
      exact Nat.div_eq_of_lt x.isLt
    simp [hz]
  · rw [Nat.mod_eq_of_lt (by omega : 64 - r % 64 < 64)]

theorem ofBitVec_xor (x y : Lane) : UInt64.ofBitVec (x ^^^ y) = UInt64.ofBitVec x ^^^ UInt64.ofBitVec y := rfl
theorem ofBitVec_and (x y : Lane) : UInt64.ofBitVec (x &&& y) = UInt64.ofBitVec x &&& UInt64.ofBitVec y := rfl
theorem ofBitVec_not (x : Lane) : UInt64.ofBitVec (~~~x) = ~~~UInt64.ofBitVec x := rfl

def parityU (a : Array UInt64) (x : Nat) : UInt64 :=
  a[x]! ^^^ a[x+5]! ^^^ a[x+10]! ^^^ a[x+15]! ^^^ a[x+20]!

def deltaU (a : Array UInt64) (x : Nat) : UInt64 :=
  parityU a ((x+4)%5) ^^^ rotlU (parityU a ((x+1)%5)) 1

def thetaU (a : Array UInt64) (i : Nat) : UInt64 := a[i]! ^^^ deltaU a (i%5)

def rhoPiU (a : Array UInt64) (i : Nat) : UInt64 :=
  let x := i%5
  let y := i/5
  let src := (x + 3*y)%5 + 5*x
  rotlU (thetaU a src) rotations[src]!

def chiU (b : Array UInt64) (i : Nat) : UInt64 :=
  let row := i/5*5
  b[i]! ^^^ ((~~~b[row+(i+1)%5]!) &&& b[row+(i+2)%5]!)

def roundU (a : Array UInt64) (constant : UInt64) : Array UInt64 :=
  let b := Array.ofFn (n := 25) fun i => rhoPiU a i.val
  Array.ofFn (n := 25) fun i => if i.val = 0 then chiU b i.val ^^^ constant else chiU b i.val

def permuteU (a : Array UInt64) : Array UInt64 :=
  rc.foldl (fun s c => roundU s (UInt64.ofBitVec c)) a

theorem parityU_M (a : State) (x : Nat) : parityU (M a) x = UInt64.ofBitVec (parity a x) := by
  simp only [parityU, parity, M_get, ← ofBitVec_xor]

theorem rhoPiU_M (a : State) (i : Nat) : rhoPiU (M a) i = UInt64.ofBitVec (rhoPi a i) := by
  simp only [rhoPiU, rhoPi, thetaU, theta, deltaU, delta, M_get, parityU_M, rotlU_ofBitVec, ← ofBitVec_xor]

theorem chiU_M (b : State) (i : Nat) : chiU (M b) i = UInt64.ofBitVec (chi b i) := by
  simp only [chiU, chi, M_get, ← ofBitVec_xor, ← ofBitVec_and, ← ofBitVec_not]

theorem roundU_M (a : State) (c : Lane) : roundU (M a) (UInt64.ofBitVec c) = M (round a c) := by
  have hb : (Array.ofFn (n := 25) fun i => rhoPiU (M a) i.val) =
      M (Array.ofFn (n := 25) fun i => rhoPi a i.val) := by
    conv => rhs; rw [M, Array.map_ofFn]
    congr 1; funext i; exact rhoPiU_M a i.val
  unfold roundU round
  rw [hb]
  simp only [Id.run, pure]
  conv => rhs; rw [M, Array.map_ofFn]
  congr 1; funext i
  simp only [Function.comp, chiU_M]
  split <;> rfl

theorem permuteU_M (a : State) : permuteU (M a) = M (permute a) := by
  simp only [permuteU, permute]
  exact Array.foldl_hom M (fun x y => roundU_M x y)

def permuteFast (a : State) : State := (permuteU (M a)).map UInt64.toBitVec

@[csimp] theorem permute_eq_fast : @permute = @permuteFast := by
  funext a
  rw [permuteFast, permuteU_M, M, Array.map_map]
  have hid : (UInt64.toBitVec ∘ UInt64.ofBitVec) = (id : Lane → Lane) := rfl
  rw [hid, Array.map_id]

def xorByteU (a : Array UInt64) (pos : Nat) (b : Byte) : Array UInt64 :=
  a.setIfInBounds (pos/8) (a[pos/8]! ^^^ UInt64.ofBitVec (b.zeroExtend 64 <<< (8*(pos%8))))

theorem xorByteU_M (a : State) (pos : Nat) (b : Byte) : xorByteU (M a) pos b = M (xorByte a pos b) := by
  simp only [xorByteU, xorByte, M, Array.map_setIfInBounds]
  rw [← M, M_get, ofBitVec_xor]

def feedU (s : Array UInt64 × Nat) (b : Byte) : Array UInt64 × Nat :=
  let lanes := xorByteU s.1 s.2 b
  if s.2+1 = 136 then (permuteU lanes, 0) else (lanes, s.2+1)

def MS (s : State × Nat) : Array UInt64 × Nat := (M s.1, s.2)

theorem feedU_M (s : State × Nat) (b : Byte) : feedU (MS s) b = MS (feed s b) := by
  simp only [feedU, feed, MS, xorByteU_M]
  split <;> simp [permuteU_M]

def finalizeU (s : Array UInt64 × Nat) : Array UInt64 :=
  permuteU (xorByteU (xorByteU s.1 s.2 0x1f) 135 0x80)

theorem finalizeU_M (s : State × Nat) : finalizeU (MS s) = M (finalize s) := by
  simp only [finalizeU, finalize, MS, xorByteU_M, permuteU_M]

def extractByteU (a : Array UInt64) (pos : Nat) : Byte :=
  (a[pos/8]!.toBitVec >>> (8*(pos%8))).truncate 8

theorem extractByteU_M (a : State) (pos : Nat) : extractByteU (M a) pos = extractByte a pos := by
  simp only [extractByteU, extractByte, M_get]

def squeezeU (a : Array UInt64) (pos : Nat) : Nat → Bytes
  | 0 => []
  | n+1 =>
    let (block, atPos) := if pos = 136 then (permuteU a, 0) else (a, pos)
    extractByteU block atPos :: squeezeU block (atPos+1) n

theorem squeezeU_M (a : State) (pos n : Nat) : squeezeU (M a) pos n = squeeze a pos n := by
  induction n generalizing a pos with
  | zero => rfl
  | succ n ih =>
    simp only [squeezeU, squeeze]
    split <;> simp [permuteU_M, extractByteU_M, ih]

def shake256Fast (m : Bytes) (length : Nat) : Bytes :=
  let a := finalizeU (m.foldl feedU (M initial.1, initial.2))
  squeezeU a 0 length

end Keccak

@[csimp] theorem shake256_eq_fast : @shake256 = @Keccak.shake256Fast := by
  funext m length
  simp only [shake256, Keccak.shake256Fast]
  have h := List.foldl_hom Keccak.MS (l := m) (init := Keccak.initial)
    (fun x y => Keccak.feedU_M x y)
  have h0 : Keccak.MS Keccak.initial = (Keccak.M Keccak.initial.1, Keccak.initial.2) := rfl
  rw [← h0, h, Keccak.finalizeU_M, Keccak.squeezeU_M]

end Spec
