# Hardened signing

Every public signing function of fastslhdsa checks its own work before it
releases a signature: `SlhDsa(p).sign`, `signPrehash` and `signInternal`,
the same three of `Scheduled(c)` / `ScheduledShaped(c, shape)` on any runner
(serial, a thread pool) with or without a key cache, hedged or
deterministic. The checks are on by default; signing without them is an
explicit opt-in under its own name (see "Unhardened mode" below). When a check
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
   whole signature must verify under the key's public key. Job-decomposed
   signing runs this verification as jobs on its runner (`release.zig`):
   md, idx_tree and idx_leaf are derived again from the released R, the FORS
   public key is recomputed from SIG_FORS and each layer's xmss_pkFromSig
   runs from the root the signer computed for the layer below; every link
   (FORS key, each layer root, the top root against PK.root) is compared, so
   it accepts exactly the signatures the sequential verification accepts.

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

## Why the second computation is a whole one

Verification already recomputes part of every fresh tree: from a layer's
WOTS+ signature it recomputes the signing leaf, and from the leaf and the
released authentication path every node on the leaf's path up to the root.
A fault in one of those values is caught by verification: the verifier
climbs to the right root while the layer above signed the wrong one. A
fault anywhere else in the tree is not: a node off the signing path lies
below exactly one authentication node (the sibling of the path at some
height), the fault changes that node, the signature releases the changed
copy, the path climbs to the faulted root, and the faulted root is what the
layer above signs. The signature verifies. The test "unhardened,
verification misses exactly the faults off the signing path below the top
tree" flips every node and every leaf of every tree once and counts exactly
this split.

So every computation of a fresh tree off the signing path must be done a
second time, independently, or come from a cache checked when it was
built. The signing path is one leaf and h' nodes out of 2^h' leaves and
2^h' - 1 nodes (0.2% of a 128s tree); the same holds for each FORS tree and
its revealed leaf. The twin pass therefore cannot be made smaller than the
fresh tree work less the paths, which is what it is now (root-only, no
authentication path, no WOTS+ signature): hardened signing computes every
fresh tree twice, and only a cache, whose trees are computed twice once per
key when it is built, removes the second computation. Running both copies
in one kernel invocation (separate registers) would share no work either:
both already run on the same multi-buffer kernels at the same instructions
per compression (see Cost).

Costs in SHA-256 compressions on SHA2-128s:

| Tier | Cache bytes | Build | Hardened signing | Unhardened signing |
| --- | --- | --- | --- | --- |
| no cache | 0 | 0 | 13 T + 2 F = 4.15 M | 7 T + F = 2.22 M |
| 2 layers, nodes from height 5 (default) | 541,201 | 1,025 T + 512 S = 0.31 G | 10 T + 2 F + 2 S = 3.30 M | 5 T + F + 2 S = 1.67 M |
| 2 layers, every node | 8,683,537 | 1,025 T = 0.30 G | 10 T + 2 F = 3.27 M | 5 T + F = 1.63 M |
| 3 layers, nodes from height 5 | 277,365,265 | 525,313 T + 262,656 S = 158 G | 8 T + 2 F + 3 S = 2.73 M | 4 T + F + 3 S = 1.39 M |

T = 292,351 per XMSS tree (512 leaves of 35 PRF, 525 F and 10 blocks of
T_len; 511 H), F = 172,018 per FORS key (14 trees of 4,096 leaves, a PRF and
an F each, and 4,095 H), S = 18,271 per 32-leaf subtree. The leaves and
nodes one signing computes, counted at the fault hook, match these terms
exactly (hardened without a cache: 13 x 512 tree leaves, plus 7 that
verification recomputes). Each layer's trees
are chosen by the message digest (2^18 at layer 4, 2^54 at layer 0), so a
cached layer must hold every tree of the layer: a third layer pays for its
build after about 2^18 signatures, and a fourth (2^27 trees) is out of
reach.

## Cost

The second computations redo the tree work below the checked roots: every
fresh XMSS tree but an uncached top one, and FORS. Verification and R add
well under 1%. Measured time follows the compression counts above: on
SHA2-128s, Intel Xeon Platinum 8488C, ReleaseFast -mcpu=native, median and
fastest of 27 interleaved runs (15 for 3 layers), one thread pinned to one
core and four threads to four, user cycles and instructions per signature
from perf stat:

| Signing | Threads | Hardened ms | Unhardened ms | Hardened / unhardened |
| --- | --- | --- | --- | --- |
| sequential | 1 | 55.7 / 55.6 | 29.8 / 29.7 | 1.87 (cycles 210.9 M / 112.8 M, instructions 517.7 M / 276.8 M) |
| scheduled, no cache | 1 | 56.1 / 56.0 | 30.1 / 30.0 | 1.87 (cycles 212.6 M / 113.7 M) |
| scheduled, no cache | 4 | 14.2 / 14.1 | 7.6 / 7.5 | 1.86 |
| 2 layers, nodes from height 5 | 1 | 44.8 / 44.8 | 22.6 / 22.6 | 1.98 (cycles 170.0 M / 86.0 M) |
| 2 layers, nodes from height 5 | 4 | 11.5 / 11.3 | 5.7 / 5.7 | 2.0 |
| 2 layers, every node | 1 | 44.3 / 44.3 | 22.2 / 22.1 | 2.0 (cycles 168.3 M / 83.7 M) |
| 2 layers, every node | 4 | 11.4 / 11.2 | 5.6 / 5.5 | 2.0 |
| 3 layers, nodes from height 5 | 1 | 37.2 / 37.2 | 19.0 / 19.0 | 1.96 |
| 3 layers, nodes from height 5 | 4 | 9.5 / 9.5 | 4.9 / 4.8 | 1.94 |

Instructions per signature over compressions in the table above are 125
to 126 for every row, and four threads run 3.90x to 3.95x faster than one: the
signing time is the compression count, and scheduling loses little. The
3-layer cache took 83 s to build on 48 threads of that machine (1,187 s on
the 4 threads of a shared AMD EPYC 9255).

`zig build bench-parallel -Doptimize=ReleaseFast` prints the current figures
for every thread count, hardened and unhardened.

The FIPS 205 component algorithms (`Fors`, `Xmss`, `Hypertree`) stay public
as building blocks: they produce parts of a signature and run no checks.
Only the signing functions above release signatures.

## Unhardened mode, an explicit opt-in

`src/slhdsa/hardening.zig` defines `Mode.unhardened`: signing without any of
the checks above. Every build has it, under names that say so and never as a
default:

- Zig: `SlhDsa(p).Unhardened` and `Scheduled(c).Unhardened` (`sign`,
  `signPrehash`, `signInternal`; with a key cache too), and
  `KeyCache.buildMode(.unhardened)`. `fastslhdsa.Hardening` names the two modes.
- C ABI: `fastslhdsa_sign_unhardened`, `fastslhdsa_signer_sign_unhardened` and
  their deterministic and pre-hash variants (eight functions). A signer's
  cache is always built and checked hardened; only the signatures skip the
  checks.
- Rust: `sign_with_options` with `SignOptions { hardening:
  Hardening::Unhardened, .. }` on `SecretKey` and `Signer`.

An unhardened signature has exactly the bytes of the hardened one (tests
check it for every parameter set, one-shot, scheduled and cached), and takes
about half the time. What it gives up is the protection of this document: a
hardware fault while signing can release a signature that, with any other
signature of the same key, lets anyone forge further signatures. Use it only
where faults are handled outside the library (for example, the caller
verifies every signature and repeats nothing on failure) or in measurements.

The deterministic simulation (`dst/`) signs unhardened to show what each
fault does without the checks and to prove the checks catch it;
`zig build bench`, `bench-sets`, `bench-shake`, `bench-ops` and `bench-parallel`
time both modes in the default build. The old build option
`-Dunsafe_unhardened_bench` is accepted and ignored.

## Tests

- `src/slhdsa/hardening_tests.zig` (in the simulation's library instance):
  for every entry point (sequential, scheduled on a serial runner and on a
  pool, cached; pure, pre-hash and internal; hedged and deterministic),
  flips at every reached fault point either release the clean bytes or fail
  with a zeroed signature; a flip while building a key cache fails the
  build or builds exactly the clean cache. Unhardened, a flip at every node
  and every leaf of every tree, judged by verification alone, verifies
  exactly when it is off the signing path below the top tree.
- `dst/`: fault campaigns against sequential, scheduled and cached signing
  and the cache build (fault_release, fault_cache, cache_build).
- `dst/mutations/library.txt`: one mutation per check removes it; the
  simulation must fail each.
