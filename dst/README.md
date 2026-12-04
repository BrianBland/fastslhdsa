# Deterministic simulation

    zig build dst -- --seed N [--cases K] [--case C] [--faults F] [--verbose]
                     [--require-ref | --no-ref] [--subject library|reference]
    scripts/dst-sweep [--first S] [--seeds N] [--jobs J] [--build-arg ARG]...
                      [-- dst arguments]
    scripts/dst-mutations [--target reference|library|all] [--only NAME]
                          [--seeds N] [--cases K] [-- dst arguments]
    tools/ref/build.sh [--acvp | --acvp-all]
    zig build dst-install -Ddst-coverage=true; dst --specs FILE --report FILE [--edges FILE]
    scripts/fuzz-campaign run|status|replay|minimize   (see campaign/README.md)

One seed derives every case: seeds, mode (internal, pure, or pre-hash with
one of the twelve FIPS 205 pre-hash functions), message
(short, ending near a SHA-256 block boundary in M', or long), context
(empty, random, 255 bytes) and opt_rand (deterministic or random). Rerun
one case with `--seed N --case C`. The summary line names every invariant
count and says whether the differential ran; `--require-ref` makes a missing
reference fatal. Exit 0 is clean, 1 is a violation, 2 is a usage or setup
error.

## Invariants

| invariant | check |
| --- | --- |
| key_layout | SK = SK.seed, SK.prf, PK.seed, PK.root and PK = SK[2n..4n] |
| sign_verify | a fresh signature verifies |
| determinism | repeat and variant signing give the same bytes; deterministic signing equals opt_rand = PK.seed |
| differential | keys, signature bytes and reference verification match slhdsa-c |
| tamper | one flipped bit in signature, message, context or public key, a pure or pre-hash signature checked in another mode, or with another pre-hash function, is rejected by both implementations |
| error_paths | signature one byte short or long is rejected; a 256-byte context fails signing with ContextTooLong and fails verification |
| verify_differential | campaign specs with verify_probes: random, multi-bit, zeroed, layer-swapped, FORS-tree-swapped, spliced and structure-uniform one-bit corruptions get the same verdict from the library and the reference, and a changed signature never verifies |
| parallel_determinism | job-decomposed signing on 1 to 8 threads (a real Pool), permuted job orders and a finer job shape signs the bytes of sequential signing |
| cache_equivalence | signing with a 1- or 2-layer KeyCache (keys from a two-key pool, each cache built once per process) signs the same bytes |
| cache_corruption | one bit flipped in a cached node, an authentication-path node, a root on the path or a cached WOTS+ chain gives CacheMismatch with a zeroed signature or the same bytes; a changed signature that verifies (a WOTS+ key signing a second value) is a violation, and hardened signing never releases a changed signature |
| fault_hook, fault_plan, fault_release, fault_verify | see below; hardened scheduled signing also releases only the clean bytes or an error |

Each invariant has a mutation in `dst/mutations/` that the simulation must kill.

## Reference

`tools/ref/build.sh` clones slhdsa-c at a pinned commit into `output/ref` (not
tracked) and builds it with `tools/ref/driver.c`, a line protocol on stdin and
stdout (hex, `-` for empty):

    keygen ALG SK_SEED SK_PRF PK_SEED   -> ok SK PK
    sign   ALG MODE SK MSG CTX RND      -> ok SIG | err REASON
    verify ALG MODE PK MSG CTX SIG      -> ok 1 | ok 0
    sizes  ALG                          -> ok N PK_BYTES SK_BYTES SIG_BYTES

MODE is internal, pure or hash:PH. `--acvp` checks the reference against the
NIST ACVP-Server SLH-DSA vectors at a pinned commit.

## Fault injection

`src/fault.zig`: core code calls `fault.inject(.point, bytes)` right after it
produces a value and before anything consumes it. The library builds it with
`fault_options.enabled = false`, so calls compile to nothing; the simulation
builds its own library instance with it enabled. Points: randomizer,
message_digest, fors_secret, fors_node, fors_root, wots_chain,
wots_public_key, xmss_node, hypertree_root, cache_entry.

Before a campaign the hook must flip exactly the planned bit (fault_hook).
A fault run signs once unhardened to count hits per point, picks a reached
point uniformly, one of its hits and one bit, then signs with that flip
unhardened (recorded as masked, valid or invalid) and hardened (the public
signing functions). A third run draws the hit from a clean hardened signing,
so the fault can land in any pass it makes (twin roots, R, verification).
Hardened, a released signature must equal the clean one (fault_release);
anything else must be error.FaultDetected. --allow-changed-valid counts
valid changed releases instead of failing, and the summary says so. The
simulation's library instance is built with the unhardened mode
(docs/HARDENING.md); the exported library has none.

`scripts/dst-mutations` runs the unmutated baseline first, then requires
every mutation in `dst/mutations/reference.txt` (slhdsa-c as the subject)
and `dst/mutations/library.txt` (a git worktree of HEAD) to fail the
simulation; a mutation whose search text no longer matches fails as stale.

## Campaign mode

`--specs` runs one JSON case descriptor per line (`dst/spec.zig`) through
the same invariants plus the faults each spec names, and `--report` gets one
line per spec: violations, bounded feature labels, code edges (with
`-Ddst-coverage=true`, which instruments the library with inline 8-bit
counters) and a digest of the clean signature. A spec whose context is 256
bytes checks only the ContextTooLong paths. `parameter_set` runs another
FIPS 205 set through the generic checks; `scheduled` adds job-decomposed
signing (threads, order_seed, shape, cache_layers, corrupt, unhardened,
fault). Every seed of the seed mode
also runs one case on each fast set and one scheduled case (`--no-sets`
skips them). `--describe` prints the
dimensions a generator may draw from. `scripts/fuzz-campaign` generates,
keeps and steers specs; see `campaign/README.md`.

## Job-decomposed signing

The library subject also signs every case through Scheme.Scheduled: on a
serial runner in order, serial with a seeded job order unhardened, on a
4-thread pool with a seeded order, and on the pool with one cached
hypertree layer. Each must equal sequential signing byte for byte
(determinism), as must sequential unhardened signing. Per fault run,
dst/scheduled_faults.zig also signs hardened on the serial runner with a
seeded order (so hit numbers repeat), alternately with the cached layer,
flips one bit at one hit (cache_entry half of the cached runs) and requires
the clean bytes, FaultDetected or CacheMismatch (fault_release); a flipped
cache_entry must be CacheMismatch (fault_cache). dst/cache_faults.zig flips
one bit while building a two-layer SHA2-128f key cache: the build must fail
or produce exactly the clean cache (cache_build). A mutation may carry an
@args line with extra dst arguments, such as more fault runs.
