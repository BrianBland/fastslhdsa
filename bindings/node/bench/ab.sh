#!/bin/sh
# Interleaved A/B: the binding against the C API on the same library build,
# alternating runs. bench/ab.sh [runs] [iterations]; prints every run and the
# median and min of the per-run medians. Needs build/bench_c (see PACKAGING.md).
set -eu
cd "$(dirname "$0")/.."
runs=${1:-9}
iterations=${2:-20}
out=build/ab.jsonl
: > "$out"
i=0
while [ "$i" -lt "$runs" ]; do
  taskset -c 0-3 build/bench_c "$iterations" >> "$out"
  taskset -c 0-3 node bench/bench.mjs "$iterations" >> "$out"
  i=$((i + 1))
done
node bench/summarize.mjs "$out"
