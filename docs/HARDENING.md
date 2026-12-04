# Hardened signing

Every public signing function of fastslhdsa checks its own work before it
releases a signature: `SlhDsa(p).sign`, `signPrehash` and `signInternal`,
the same three of `Scheduled(c)` / `ScheduledShaped(c, shape)` on any runner
(serial, a thread pool) with or without a key cache, hedged or
deterministic. There is no option to turn the checks off. When a check
fails, the signature buffer is zeroed and signing returns
`error.FaultDetected` (or `error.CacheMismatch` when a cached value is
wrong); nothing partial is released.

## Why

SLH-DSA signs the root of each hypertree layer with a one-time WOTS+ key of
the layer above (the FORS public key with a layer-0 key). Every signature
that uses a given WOTS+ key signs the same root. If a hardware fault (a bit
flip in a register, cache or memory) corrupts a node while a tree is
computed, the WOTS+ key signs a different value, and two WOTS+ signatures
of different values under one key let anyone sign further values with it.
Verifying the finished signature does not catch this when the corrupted
node is also on the released authentication path: the signature is then
consistent with the wrong root and verifies. So each signed root must be
known to be right independently of the signature that carries it: computed
a second time, compared with PK.root, or read from a checked cache.

## What is checked, and when

Sequential signing (`SlhDsa(p).sign` and friends):

1. R = PRF_msg(SK.prf, opt_rand, M') and the H_msg digest, split into md,
   idx_tree and idx_leaf.
2. FORS: `Fors.sign` returns the signature and the public key; a second,
   root-only pass (`Fors.publicKey`, separate buffers) recomputes the public
   key. The two must match before layer 0 signs it.
3. Each hypertree layer: `Xmss.sign` builds the tree, its authentication
   path and the WOTS+ signature of the root below (already checked). Below
   the top layer, a second root-only pass (`Xmss.treeRoot`) recomputes the
   layer's root, which must match before the layer above signs it; the top
   layer's root must equal PK.root.
4. Release check: R is recomputed and must equal the signature's R, and the
   whole signature must verify under the key's public key.

Job-decomposed signing (`Scheduled`): the tree jobs include twin jobs that
recompute every fresh layer's subtree roots and every FORS subtree root into
separate arrays. `combine` climbs both copies and compares the FORS public
key and the fresh layer roots before any WOTS+ job runs. Without a cache the
top layer has no twin: its root is compared with PK.root instead. With a
cache, each cached layer's stored node at the lowest stored height is
compared with the recomputed subtree of the signing leaf, the cached path is
climbed through the cached WOTS+ signatures and authentication paths to
PK.root (`CacheMismatch` on any difference), and then the same release
check as above runs.

Key cache build (`KeyCache.build`): every tree below the top cached layer is
built twice and compared node for node; the top tree's root must equal
PK.root; every cached WOTS+ signature is checked to chain to the stored node
of its leaf. A mismatch fails the build with `FaultDetected` (or
`KeyInconsistent` for a wrong PK.root) and leaves the cache unbuilt.

The second computations run in separate passes into separate buffers from
SK.seed, PK.seed and the addresses, so one transient fault changes at most
one of the two results and the comparison catches it.

## A single fault at each stage

| Stage | Effect of one flipped bit | Caught by |
| --- | --- | --- |
| R (PRF_msg) | the digest and every index follow the wrong R | R recomputed at release |
| H_msg digest, idx_tree, idx_leaf, md | signing at indices the verifier does not derive from R | verification (unused digest bits change nothing) |
| FORS secret value (PRF) inside a tree | wrong leaf, wrong tree root and FORS public key | twin FORS public key |
| FORS secret value revealed in the signature | revealed value does not hash to the leaf | verification |
| FORS tree node, FORS public key (T_k) | wrong public key, possibly with a consistent authentication path | twin FORS public key |
| WOTS+ chain value, WOTS+ public key (leaf), XMSS node of a fresh tree | wrong layer root, possibly with a consistent authentication path | twin root (PK.root at the top) |
| Chain value captured into the signing leaf's WOTS+ signature | signature does not lead to the leaf | twin root or verification |
| Authentication path copied into the signature | wrong root on verification | verification |
| WOTS+ message or checksum digits | chains revealed at other positions; signature does not verify | verification |
| WOTS+ signing of a checked root | signature does not lead to the leaf | verification |
| Cached node, root or WOTS+ signature read at sign time | wrong cached path | stored-node comparison, cached path to PK.root, verification |
| Tree node or signature while building a cache | a cached layer that signs a wrong root | twin trees, top root against PK.root, chain check |
| A comparison's own operands (the twin side) | the comparison fails | (a false alarm: FaultDetected) |

A fault that persists in a shared input (SK.seed, PK.seed, a tree index)
changes both computations alike. It is caught by the top root against
PK.root or by verification, which derive everything from the public key and
R; a persistent change of SK.prf or opt_rand yields a valid signature with
another randomizer, which reveals nothing (hedged signing draws R at random
anyway). The design assumes one fault per signing: a second fault that
skips the comparison meant to catch the first is outside it.

## Cost

The second computations redo the tree work below the checked roots: every
fresh XMSS tree but an uncached top one, and FORS. Verification and R add
well under 1%. On SHA2-128s (AMD EPYC 9255, ReleaseFast, a shared and
loaded machine, fastest of 21 interleaved runs on one pinned CPU): sequential
signing 30.9 ms hardened against 16.6 ms unhardened (1.86x); scheduled on one
thread 31.8 against 17.0 ms; with a 2-layer key cache 25.8 against 12.5 ms.
`zig build bench-parallel -Doptimize=ReleaseFast -Dunsafe_unhardened_bench=true`
prints the current figures for every thread count.

The FIPS 205 component algorithms (`Fors`, `Xmss`, `Hypertree`) stay public
as building blocks: they produce parts of a signature and run no checks.
Only the signing functions above release signatures.

## Unhardened mode, for measurement only

`src/slhdsa/hardening.zig` defines `Mode.unhardened`: signing without any of
the checks above. It exists only in library instances built with the build
option `unsafe_unhardened_bench` (`SlhDsa(p).Unhardened`,
`Scheduled(c).Unhardened`, `KeyCache.buildMode`); asking for it anywhere else
is a compile error. The exported `fastslhdsa` module never has it. The
deterministic simulation (`dst/`) builds its own instance with it, to show
what each fault does without the checks and to prove the checks catch it;
`zig build bench` and `zig build bench-parallel` time it next to the
hardened signing when built with `-Dunsafe_unhardened_bench=true`.

## Tests

- `src/slhdsa/hardening_tests.zig` (in the simulation's library instance):
  for every entry point (sequential, scheduled on a serial runner and on a
  pool, cached; pure, pre-hash and internal; hedged and deterministic),
  flips at every reached fault point either release the clean bytes or fail
  with a zeroed signature; a flip while building a key cache fails the
  build or builds exactly the clean cache.
- `dst/`: fault campaigns against sequential, scheduled and cached signing
  and the cache build (fault_release, fault_cache, cache_build).
- `dst/mutations/library.txt`: one mutation per check removes it; the
  simulation must fail each.
