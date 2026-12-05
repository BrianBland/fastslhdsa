#!/bin/sh
# Interleaved A/B: the binding against the C API on the same library build,
# alternating runs. bench/ab.sh [runs] [iterations]; prints every run and the
# median and min of the per-run medians. Needs build/bench_c (npm run build:native).
# FASTSLHDSA_BENCH_CPUS picks the CPUs (taskset list, default 0-3).
set -eu
cd "$(dirname "$0")/.."
runs=${1:-9}
iterations=${2:-20}
cpus=${FASTSLHDSA_BENCH_CPUS:-0-3}
out=build/ab.jsonl
: > "$out"
i=0
while [ "$i" -lt "$runs" ]; do
  taskset -c "$cpus" build/bench_c "$iterations" >> "$out"
  taskset -c "$cpus" node bench/bench.mjs "$iterations" >> "$out"
  i=$((i + 1))
done
node bench/summarize.mjs "$out"
