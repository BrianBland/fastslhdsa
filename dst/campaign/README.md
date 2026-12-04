# Steered fuzz campaigns

    scripts/fuzz-campaign run [--config dst/campaign/default.json] [--slices N] [--until-event]
    scripts/fuzz-campaign status [--last N]
    scripts/fuzz-campaign replay [--limit N] [--backend NAME]
    scripts/fuzz-campaign minimize --invariant NAME 'SPEC_JSON'
    scripts/fuzz-campaign uncovered [--backend NAME]

The campaign runs the deterministic simulation continuously in bounded
slices and is steered between slices by an agent (or a person) that edits
the generators, weights, invariants and mutators while the corpus is kept.

## Pieces

| piece | where |
| --- | --- |
| spec: one case as JSON (mode, pre-hash, lengths, opt_rand, fill, faults, and any dimension the simulation describes) | `dst/spec.zig` |
| executor: `dst --specs FILE --report FILE [--edges FILE]`, every invariant of the seed mode plus spec-chosen faults | `dst/campaign.zig` |
| feedback: bounded feature labels (mode, length and block-boundary classes, rejection kinds, fault point x pass x outcome x signature region, hit-count buckets) and code edges from `-Ddst-coverage=true` (inline 8-bit counters on the library module) | `dst/features.zig`, `dst/coverage.zig` |
| dimensions: `dst --describe` lists fault points, modes, pre-hash functions, opt_rand modes, passes, capabilities; the generator reads it instead of hard-coding them | `dst/campaign.zig` |
| operator weights: generators (message length classes including block boundaries, contexts 0/partial/255/256, opt_rand, fill, faults: count, point, pass, position), backends with their build arguments, corpus mutators | `dst/campaign/*.json` |
| runner: generation, slices, corpus, objectives, minimization, events | `scripts/fuzz-campaign` |

## A run

Every `run` first generates 2000 fresh and mutated specs and has
`dst --check-specs` validate them without running any; a generator that
emits invalid specs stops the run with an objective before it costs a slice.

## A slice

1. Pick a backend by weight and build (or reuse) its coverage binary, keyed
   by HEAD and the hash of uncommitted changes.
2. Generate specs: a `fresh` share from the generator weights and a
   `mutate` share from corpus entries (favouring entries with rare
   features) through the weighted mutators.
3. Run them on a shard layout drawn by weight (`3|4`: two processes of one
   CPU each; `3,4`: one process whose pool threads use both), with
   the reference driver for the differential checks. A crash restarts the
   shard after the crashing spec.
4. Admit to the corpus every spec that reached a new feature label or code
   edge. Group violations and crashes by signature (invariant and message
   without numbers); minimize the first of each and keep it under
   `objectives/` with its repro command.
5. Equivalence probes: re-run a few specs (faults removed) on another
   backend; the signatures must be identical.
6. Write `progress/slice-N.json` and a line of `progress.jsonl`: cases,
   rate, features total and new, edges known and new, corpus size,
   objectives, and yields per generator or mutator.

State lives in `output/fuzz/` (not tracked). Specs describe their case
completely, so the corpus stays valid across generator and weight changes;
`replay` re-runs it after code changes and requires every entry to pass
and sign the same bytes it signed when admitted.

`uncovered` maps the coverage counters no spec of a build reached to source
lines (the instrumentation's PC table and addr2line). Edge maps belong to
one build (backend, HEAD and a hash of the Zig sources), so edges compare
only within a build; feature labels are global.

## Steering

`run --until-event` returns (exit 3) at the first event that needs a decision:

- **objective**: a violation, crash, backend mismatch or invalid generated spec.
  Read the minimized repro; decide whether it is a library bug or a harness
  bug, with evidence.
- **plateau**: no new feature or edge for `plateau_slices` slices of the
  current config revision. Read `status` (rarest features, yields per
  origin), then change the generators, weights or mutators toward what the
  corpus never reaches, or add an invariant. Judge the change by the yield of
  the slices after it against the ones before; revert changes that lower it.
- **upstream**: new commits touching `src/` or `build.zig`. Pull, read the
  diff, add dimensions, fault points, invariants and mutations for the new
  code paths, then `replay` the corpus on the new code.
- **new_dimension**: `dst --describe` changed (a new fault point, mode or
  capability); give it weight.

Every config revision is kept in `output/fuzz/configs/` and recorded in
`state.json`, so per-revision yields stay comparable. Changes that only
reshuffle seeds are not improvements; record what changed and the evidence
in the steering log (`output/fuzz/steering.md`).

Each new invariant gets a mutation in `dst/mutations/` that the simulation
must kill (`scripts/dst-mutations`).
