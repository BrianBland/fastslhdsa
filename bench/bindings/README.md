# Language benchmark harnesses

One harness per language times the same operations through that language's public API
and prints the same JSON Lines, so the results compare across languages and machines.
`bench/run` drives them all and writes `bench/results/<platform>.json`, which
`scripts/charts` turns into the charts under `docs/charts/`.

```sh
bench/run                                   # every language, SLH-DSA-SHA2-128s
bench/run --languages zig,c --sets all      # the native library, all 12 parameter sets
bench/run --cpu-list 0-7 --rounds 9         # pinned (Linux), more rounds
```

On a virtual machine where identical binaries run at different speeds depending only on
where their files sit in memory, one build is one sample. Build the same commit in several
checkouts (`bench/run --rounds 1 --runs 1` builds every harness), time each checkout with
`bench/run --no-build --output copy-N.json`, and keep every row's minimum over the copies
with `bench/min-over-copies --output bench/results/<platform>.json copy-*.json`.

## Contract

`bench/bindings/<lang>/run` is a bash script run from the repository root. It builds
what it needs from this checkout (build logs on stderr, build output in ignored
directories), then prints one JSON object per line on stdout and nothing else.

Inputs (environment):

| Variable | Meaning | Default |
| --- | --- | --- |
| `FASTSLHDSA_BENCH_SCENARIOS` | comma list of `keygen`, `sign`, `signer_<T>`, `signer_all`, `verify` | `keygen,sign,signer_1,signer_4,verify` |
| `FASTSLHDSA_BENCH_SETS` | comma list of FIPS 205 names, or `all` | `SLH-DSA-SHA2-128s` |
| `FASTSLHDSA_BENCH_RUNS` | timed runs per scenario; `verify` runs ten times as many | `15` |
| `FASTSLHDSA_BENCH_THREADS_ALL` | threads of `signer_all` | none |
| `FASTSLHDSA_BENCH_PLATFORM`, `_CPU`, `_CORES`, `_COMMIT` | copied into every row | `unknown`, `0` |
| `FASTSLHDSA_BENCH_BUILD_JOBS` | limits zig build jobs | all cores |
| `FASTSLHDSA_BENCH_SKIP_BUILD` | `1`: run what an earlier run built, build nothing | `0` |

Method, the same in every language:

- `keygen`: a key pair from operating system randomness.
- `sign`: one-shot hedged signing of a 32-byte message (byte `i` = `i`) with an empty context.
- `signer_<T>`: the Signer handle with `T` threads and the top two hypertree layers cached
  (the bindings' default), created before timing; each run times one `sign` call.
- `verify`: verification of a valid signature made before timing.
- At least three untimed warm-up calls first, more for JIT runtimes. Each timed run is one
  call on the language's monotonic clock. Results are asserted (every verify returns true,
  the last signature of each signing scenario verifies).
- Signing is always hardened; there is no other signing path to time.

Output row, keys in this order:

```json
{"language":"C","platform":"linux-x86_64","cpu":"...","cores":192,"library_commit":"...","parameter_set":"SLH-DSA-SHA2-128s","scenario":"sign","runs":15,"median_ms":4.1,"min_ms":4.0}
```

`median_ms` is `sorted[runs / 2]`, `min_ms` the fastest run. Language names: Zig, C,
Python, Node.js, WebAssembly, Rust, Go, Java, C#, Ruby, Swift. The C ABI caps a signer at
16 threads (`FASTSLHDSA_THREADS_MAX`); the Zig harness takes up to 192. WebAssembly runs
on one thread, so `bench/run` gives it no multi-threaded signer scenarios.
