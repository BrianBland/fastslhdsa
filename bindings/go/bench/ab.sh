#!/usr/bin/env bash
# Interleaved A/B of SHA2-128s through the Go binding against the C API on the
# same static library: rounds alternate C and Go for each operation.
#   bench/ab.sh [rounds=9]     (run from bindings/go after go generate)
set -euo pipefail
cd "$(dirname "$0")/.."
rounds="${1:-9}"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
key="$(go list -f '{{context.GOOS}}_{{context.GOARCH}}' .)"
cc="$(go env CC)"
$cc -O2 -I . testdata/bench.c "libfastslhdsa_$key.a" -lpthread -o "$work/cbench"
go test -c -o "$work/gobench" .
cpu_single="${FASTSLHDSA_BENCH_CPU:-2}"
declare -A iterations=([sign]=40 [signer1]=40 [signer4]=100 [verify]=2000)
declare -A gobench=([sign]=BenchmarkSign$ [signer1]=BenchmarkSignerSign/threads=1$ [signer4]=BenchmarkSignerSign/threads=4$ [verify]=BenchmarkVerify$)
echo "load: $(cut -d' ' -f1-3 /proc/loadavg)  cpu: $(grep -m1 'model name' /proc/cpuinfo | cut -d: -f2)"
for op in ${FASTSLHDSA_BENCH_OPS:-sign signer1 signer4 verify}; do
  pin=(taskset -c "$cpu_single")
  if [[ $op == signer4 ]]; then
    pin=()
    [[ -n "${FASTSLHDSA_BENCH_CPUS4:-}" ]] && pin=(taskset -c "$FASTSLHDSA_BENCH_CPUS4")
  fi
  : > "$work/c.$op"; : > "$work/go.$op"
  for ((round = 0; round < rounds; round++)); do
    "${pin[@]}" "$work/cbench" "$op" "${iterations[$op]}" | awk '{print $2}' >> "$work/c.$op"
    "${pin[@]}" "$work/gobench" -test.run '^$' -test.bench "${gobench[$op]}" -test.benchtime "${iterations[$op]}x" -test.cpu 1 |
      awk '/ns\/op/ {print $3}' >> "$work/go.$op"
  done
  stats() { sort -n "$1" | awk '{a[NR]=$1} END {printf "median %.1f us  min %.1f us", a[int((NR+1)/2)]/1000, a[1]/1000}'; }
  echo "$op  C: $(stats "$work/c.$op")   Go: $(stats "$work/go.$op")"
done
echo "load: $(cut -d' ' -f1-3 /proc/loadavg)"
