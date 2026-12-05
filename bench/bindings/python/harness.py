"""Times the Python binding as the bench/bindings harness contract says and
prints one JSON line per (parameter set, scenario) on stdout."""

import json
import os
import sys
import time

import fastslhdsa
from fastslhdsa import ParameterSet, Signer

LANGUAGE = "Python"
SCENARIOS_DEFAULT = "keygen,sign,signer_1,signer_4,verify"
SETS_DEFAULT = "SLH-DSA-SHA2-128s"
RUNS_DEFAULT = 15
VERIFY_RUNS_FACTOR = 10
WARMUP_CALLS = 3
MESSAGE_BYTES = 32
CACHE_LAYERS = 2
THREADS_MAX = 16
NANOSECONDS_PER_MILLISECOND = 1e6
SIGNER_PREFIX = "signer_"
MESSAGE = bytes(range(MESSAGE_BYTES))


def fail(message):
    sys.exit("python harness: " + message)


def environment_list(name, default):
    values = [value for value in os.environ.get(name, default).split(",") if value]
    if not values:
        fail(name + " is empty")
    return values


def positive_integer(name, default):
    text = os.environ.get(name, default)
    if not text.isdigit() or int(text) <= 0:
        fail(name + " must be a positive integer, got " + repr(text))
    return int(text)


def signer_threads(scenario):
    """The thread count of signer_<T> or signer_all."""
    count = scenario[len(SIGNER_PREFIX):]
    if count == "all":
        threads = positive_integer("FASTSLHDSA_BENCH_THREADS_ALL", "")
    elif count.isdigit():
        threads = int(count)
    else:
        fail("unknown scenario " + repr(scenario))
    if threads == 0 or threads > THREADS_MAX:
        fail(scenario + " needs 1.." + str(THREADS_MAX) + " threads, got " + str(threads))
    return threads


def measure(operation, runs):
    """Returns the sorted run times in milliseconds and the last result."""
    assert runs > 0
    for _ in range(WARMUP_CALLS):
        operation()
    times = []
    result = None
    for _ in range(runs):
        start = time.perf_counter_ns()
        result = operation()
        times.append((time.perf_counter_ns() - start) / NANOSECONDS_PER_MILLISECOND)
    times.sort()
    assert len(times) == runs
    return times, result


def run_scenario(parameter_set, scenario, runs):
    public_key, secret_key = fastslhdsa.keygen(parameter_set)
    if scenario == "keygen":
        return measure(lambda: fastslhdsa.keygen(parameter_set), runs)[0]
    if scenario == "verify":
        signature = fastslhdsa.sign(secret_key, MESSAGE)
        times, valid = measure(lambda: fastslhdsa.verify(public_key, MESSAGE, signature), runs * VERIFY_RUNS_FACTOR)
        assert valid
        return times
    if scenario == "sign":
        times, signature = measure(lambda: fastslhdsa.sign(secret_key, MESSAGE), runs)
    elif scenario.startswith(SIGNER_PREFIX):
        with Signer(secret_key, threads=signer_threads(scenario), cache_layers=CACHE_LAYERS) as signer:
            times, signature = measure(lambda: signer.sign(MESSAGE), runs)
    else:
        fail("unknown scenario " + repr(scenario))
    if not fastslhdsa.verify(public_key, MESSAGE, signature):
        fail(scenario + ": the last signature does not verify")
    return times


def main():
    scenarios = environment_list("FASTSLHDSA_BENCH_SCENARIOS", SCENARIOS_DEFAULT)
    sets = environment_list("FASTSLHDSA_BENCH_SETS", SETS_DEFAULT)
    if sets == ["all"]:
        sets = [parameter_set.fips_name for parameter_set in ParameterSet]
    runs = positive_integer("FASTSLHDSA_BENCH_RUNS", str(RUNS_DEFAULT))
    header = {
        "language": LANGUAGE,
        "platform": os.environ.get("FASTSLHDSA_BENCH_PLATFORM", "unknown"),
        "cpu": os.environ.get("FASTSLHDSA_BENCH_CPU", "unknown"),
        "cores": int(os.environ.get("FASTSLHDSA_BENCH_CORES", "0")),
        "library_commit": os.environ.get("FASTSLHDSA_BENCH_COMMIT", "unknown"),
    }
    for name in sets:
        parameter_set = ParameterSet.from_name(name)
        for scenario in scenarios:
            times = run_scenario(parameter_set, scenario, runs)
            record = dict(header, parameter_set=name, scenario=scenario, runs=len(times),
                          median_ms=times[len(times) // 2], min_ms=times[0])
            print(json.dumps(record, separators=(",", ":")), flush=True)


if __name__ == "__main__":
    main()
