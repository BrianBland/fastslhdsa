#!/usr/bin/env python3
"""SLH-DSA-SHA2-128s latency through the Python binding against the C ABI on the
same library, interleaved: each round runs the C program and then the Python
code for every operation, so load drifts hit both alike.

  python3 scripts/bench.py [--rounds 9] [--iterations 5] [--cpu 2]

Run with the interpreter of an environment where fastslhdsa is installed and a
C compiler on PATH (CC or cc). Single-threaded operations are pinned to --cpu
with taskset when it exists. Prints, per operation, the median and minimum over
rounds of each round's median, in milliseconds, and the binding's overhead.
"""

from __future__ import annotations

import argparse
import os
import shutil
import statistics
import subprocess
import sys
import tempfile
import time
from pathlib import Path

import fastslhdsa
from fastslhdsa._native import library_path

HERE = Path(__file__).resolve().parent
OPERATIONS = ("sign", "signer1", "signer4", "verify")
SINGLE_THREADED = ("sign", "signer1", "verify")
MESSAGE = b"benchmark message of 32 bytes..\0"


def build_c(work: Path, header_directory: Path) -> Path:
    compiler = os.environ.get("CC") or shutil.which("cc")
    if compiler is None:
        sys.exit("bench: no C compiler (set CC)")
    library = library_path()
    link = work / "lib"
    link.mkdir()
    shutil.copy(library, link / library.name)
    executable = work / "bench_c"
    subprocess.run(
        [compiler, "-O2", "-std=c99", str(HERE / "bench_c.c"), f"-I{header_directory}", f"-L{link}", "-lfastslhdsa",
         f"-Wl,-rpath,{library.parent}", "-o", str(executable)],
        check=True,
    )
    return executable


def pin_prefix(operation: str, cpu: int) -> list:
    if operation in SINGLE_THREADED and shutil.which("taskset"):
        return ["taskset", "-c", str(cpu)]
    return []


def run_c(executable: Path, operation: str, iterations: int, cpu: int) -> float:
    output = subprocess.run(
        pin_prefix(operation, cpu) + [str(executable), operation, str(iterations)], check=True, capture_output=True, text=True
    ).stdout.split()
    assert len(output) == iterations
    return statistics.median(int(value) for value in output) / 1e6


PYTHON_WORKER = """
import statistics, sys, time
import fastslhdsa
operation, iterations = sys.argv[1], int(sys.argv[2])
message = %r
public_key, secret_key = fastslhdsa.keygen()
signature = fastslhdsa.sign(secret_key, message)
signer = None
if operation.startswith("signer"):
    signer = fastslhdsa.Signer(secret_key, threads=int(operation[-1]), cache_layers=2)
times = []
for _ in range(iterations):
    start = time.perf_counter_ns()
    if signer is not None:
        signer.sign(message)
    elif operation == "sign":
        fastslhdsa.sign(secret_key, message)
    else:
        assert fastslhdsa.verify(public_key, message, signature)
    times.append(time.perf_counter_ns() - start)
if signer is not None:
    signer.close()
print(statistics.median(times) / 1e6)
""" % (MESSAGE,)


def run_python(operation: str, iterations: int, cpu: int) -> float:
    output = subprocess.run(
        pin_prefix(operation, cpu) + [sys.executable, "-c", PYTHON_WORKER, operation, str(iterations)],
        check=True, capture_output=True, text=True,
    ).stdout
    return float(output)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--rounds", type=int, default=9)
    parser.add_argument("--iterations", type=int, default=5)
    parser.add_argument("--cpu", type=int, default=2)
    parser.add_argument("--include", type=Path, default=HERE.parent.parent.parent / "include")
    parser.add_argument("--operations", default=",".join(OPERATIONS))
    arguments = parser.parse_args()
    operations = arguments.operations.split(",")
    print(f"library {fastslhdsa.library_version()} ({fastslhdsa.cpu_variant()}), {library_path()}")
    print(f"load average at start: {os.getloadavg()}")
    with tempfile.TemporaryDirectory() as work:
        executable = build_c(Path(work), arguments.include)
        results = {operation: {"c": [], "python": []} for operation in operations}
        for round_index in range(arguments.rounds):
            for operation in operations:
                results[operation]["c"].append(run_c(executable, operation, arguments.iterations, arguments.cpu))
                results[operation]["python"].append(run_python(operation, arguments.iterations, arguments.cpu))
    print(f"load average at end: {os.getloadavg()}")
    print(f"{'operation':10} {'C median':>10} {'C min':>9} {'Py median':>10} {'Py min':>9} {'overhead (median)':>18}")
    for operation in operations:
        c_values, python_values = results[operation]["c"], results[operation]["python"]
        c_median, python_median = statistics.median(c_values), statistics.median(python_values)
        print(
            f"{operation:10} {c_median:10.3f} {min(c_values):9.3f} {python_median:10.3f} {min(python_values):9.3f} "
            f"{(python_median / c_median - 1) * 100:+17.1f}%"
        )
    return 0


if __name__ == "__main__":
    sys.exit(main())
