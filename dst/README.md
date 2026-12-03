# Deterministic simulation

    zig build dst -- --seed N [--cases K] [--case C] [--require-ref | --no-ref]
    scripts/dst-sweep [--first S] [--seeds N] [--jobs J] [-- dst arguments]
    scripts/dst-mutations [--target reference|library|all] [--only NAME]
    tools/ref/build.sh [--acvp | --acvp-all]

One seed derives every case: seeds, mode (internal or pure), message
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
| tamper | one flipped bit in signature, message, context or public key, or pure checked as internal, is rejected by both implementations |
| error_paths | signature one byte short or long is rejected; a 256-byte context fails signing with ContextTooLong and fails verification |
| fault_* | see below |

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

A fault run signs once clean to count hits per point, picks a reached point
uniformly, one of its hits and one bit, then signs twice with that flip:
without verify-after-sign (the faulted signature is recorded as invalid or
masked) and with it, where the invariant is that a released signature is
either the clean one or valid under both implementations (a flipped
randomizer gives another valid signature); anything else must be
error.FaultDetected.
