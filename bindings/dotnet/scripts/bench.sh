#!/usr/bin/env bash
# Interleaved A/B latency of SLH-DSA-SHA2-128s through the C ABI and through the .NET binding,
# both on the same shared library (the one zig build lib produced for the binding's build).
#   bindings/dotnet/scripts/bench.sh [runs=9]
# Single-threaded operations are pinned to CPU ${BENCH_CPU:-2}, the 4-thread signer to
# CPUs ${BENCH_CPUS4:-0-3}.
set -euo pipefail
here="$(cd "$(dirname "$0")/.." && pwd)"
runs="${1:-9}"
zig="${ZIG:-zig}"
work="$here/bench/obj"
mkdir -p "$work"

dotnet build "$here/bench/FastSlhDsa.Bench" -c Release -v quiet -nologo -o "$work/dotnet" >/dev/null
lib="$work/dotnet"
"$zig" cc -O2 -std=c99 -D_POSIX_C_SOURCE=199309L -I "$here/../../include" "$here/bench/c/bench.c" \
  -L "$lib" -lfastslhdsa -Wl,-rpath,"$lib" -o "$work/bench-c"

echo "load: $(cut -d' ' -f1-3 /proc/loadavg)  cpu: $(grep -m1 'model name' /proc/cpuinfo | cut -d: -f2)"
for op in sign signer1 signer4 verify; do
  case "$op" in
    sign) iterations=10; cpus="${BENCH_CPU:-2}" ;;
    signer1) iterations=20; cpus="${BENCH_CPU:-2}" ;;
    signer4) iterations=40; cpus="${BENCH_CPUS4:-0-3}" ;;
    verify) iterations=300; cpus="${BENCH_CPU:-2}" ;;
  esac
  for run in $(seq "$runs"); do
    taskset -c "$cpus" "$work/bench-c" "$op" "$iterations"
    taskset -c "$cpus" dotnet "$work/dotnet/FastSlhDsa.Bench.dll" "$op" "$iterations"
  done
done
