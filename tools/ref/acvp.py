"""Checks the reference driver against NIST ACVP SLH-DSA internalProjection files."""

import argparse
import concurrent.futures
import json
import os
import subprocess
import sys


def hex_or_dash(value):
    return value if value else "-"


def mode_of(group, test):
    if group.get("signatureInterface") == "internal":
        return "internal"
    if group.get("preHash") == "preHash":
        return "hash:" + test["hashAlg"]
    return "pure"


def keygen_cases(document):
    for group in document["testGroups"]:
        for test in group["tests"]:
            request = "keygen %s %s %s %s" % (
                group["parameterSet"], test["skSeed"], test["skPrf"], test["pkSeed"])
            expected = "ok %s %s" % (test["sk"].lower(), test["pk"].lower())
            yield group["parameterSet"], "keyGen", test["tcId"], request, expected


def siggen_cases(document):
    for group in document["testGroups"]:
        for test in group["tests"]:
            mode = mode_of(group, test)
            context = "-" if mode == "internal" else hex_or_dash(test.get("context", ""))
            randomness = "-" if group["deterministic"] else test["additionalRandomness"]
            request = "sign %s %s %s %s %s %s" % (
                group["parameterSet"], mode, test["sk"], hex_or_dash(test["message"]),
                context, randomness)
            expected = "ok %s" % test["signature"].lower()
            yield group["parameterSet"], "sigGen", test["tcId"], request, expected


def sigver_cases(document):
    for group in document["testGroups"]:
        for test in group["tests"]:
            mode = mode_of(group, test)
            context = "-" if mode == "internal" else hex_or_dash(test.get("context", ""))
            request = "verify %s %s %s %s %s %s" % (
                group["parameterSet"], mode, test["pk"], hex_or_dash(test["message"]),
                context, hex_or_dash(test["signature"]))
            expected = "ok 1" if test["testPassed"] else "ok 0"
            yield group["parameterSet"], "sigVer", test["tcId"], request, expected


def run_batch(driver, cases):
    process = subprocess.Popen([driver], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
    failures = []
    for parameter_set, kind, test_id, request, expected in cases:
        process.stdin.write(request + "\n")
        process.stdin.flush()
        response = process.stdout.readline().strip()
        if response != expected:
            failures.append("%s %s tcId=%s: got %.60s" % (kind, parameter_set, test_id, response))
    process.stdin.close()
    if process.wait() != 0:
        failures.append("driver exited with status %d" % process.returncode)
    return failures


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--driver", required=True)
    parser.add_argument("--parameter-set", required=True)
    parser.add_argument("files", nargs=3, help="keyGen sigGen sigVer internalProjection.json")
    arguments = parser.parse_args()
    generators = [keygen_cases, siggen_cases, sigver_cases]
    cases = []
    for generator, path in zip(generators, arguments.files):
        with open(path) as handle:
            document = json.load(handle)
        for case in generator(document):
            if arguments.parameter_set in ("all", case[0]):
                cases.append(case)
    if not cases:
        print("acvp: no cases selected", file=sys.stderr)
        return 1
    workers = max(1, os.cpu_count() or 1)
    batches = [cases[index::workers] for index in range(workers)]
    with concurrent.futures.ThreadPoolExecutor(workers) as pool:
        results = pool.map(lambda batch: run_batch(arguments.driver, batch), batches)
        failures = [failure for result in results for failure in result]
    counts = {}
    for case in cases:
        counts[case[1]] = counts.get(case[1], 0) + 1
    summary = " ".join("%s=%d" % item for item in sorted(counts.items()))
    print("acvp %s: %d cases (%s), %d failures" % (
        arguments.parameter_set, len(cases), summary, len(failures)))
    for failure in failures[:20]:
        print("FAIL " + failure)
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
