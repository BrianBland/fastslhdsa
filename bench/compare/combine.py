"""Combines the raw samples of bench/compare/run into the results JSON.

Every sample of every round is pooled per (library, threads, scenario): the
median and the minimum are taken over all of them. Usage:
  combine.py libraries.json raw.jsonl output.json --library-commit SHA --platform NAME
"""
import argparse
import datetime
import json
import statistics

SCENARIOS = ("keygen", "sign", "verify")
PARAMETER_SET = "SLH-DSA-SHA2-128s"
DECIMALS = 4


def cpu_model():
    with open("/proc/cpuinfo", encoding="ascii") as cpuinfo:
        for line in cpuinfo:
            if line.startswith("model name"):
                return line.split(":", 1)[1].strip()
    raise SystemExit("combine: no model name in /proc/cpuinfo")


def logical_cpus():
    with open("/proc/cpuinfo", encoding="ascii") as cpuinfo:
        return sum(1 for line in cpuinfo if line.startswith("processor"))


def pooled_samples(raw_path):
    pooled = {}
    rounds = set()
    cpu_sets = {}
    sessions = []
    with open(raw_path, encoding="utf-8") as raw:
        for line in raw:
            record = json.loads(line)
            if "session" in record:
                sessions.append(record)
                continue
            key = (record["id"], record["threads"])
            rounds.add(record["round"])
            cpu_sets[key] = record["cpus"]
            for scenario in SCENARIOS:
                pooled.setdefault(key + (scenario,), []).extend(record["samples"][scenario + "_ms"])
    return pooled, sorted(rounds), cpu_sets, sessions


def rows_for(libraries, pooled, cpu_sets):
    rows = []
    for (library_id, threads), cpus in cpu_sets.items():
        library = libraries[library_id]
        scenarios = ["sign"] if threads > 1 else library["scenarios"]
        for scenario in scenarios:
            samples = pooled[(library_id, threads, scenario)]
            assert samples, (library_id, threads, scenario)
            rows.append({
                "library": library["library"],
                "version": library["version"],
                "language": library["language"],
                "hardened": library["hardened"],
                "threads": threads,
                "cpus": cpus,
                "scenario": scenario,
                "runs": len(samples),
                "median_ms": round(statistics.median(samples), DECIMALS),
                "min_ms": round(min(samples), DECIMALS),
            })
    return rows


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("libraries")
    parser.add_argument("raw")
    parser.add_argument("output")
    parser.add_argument("--library-commit", required=True)
    parser.add_argument("--platform", required=True)
    arguments = parser.parse_args()
    with open(arguments.libraries, encoding="utf-8") as handle:
        libraries = json.load(handle)["libraries"]
    pooled, rounds, cpu_sets, sessions = pooled_samples(arguments.raw)
    result = {
        "platform": arguments.platform,
        "cpu": cpu_model(),
        "cores": logical_cpus(),
        "library_commit": arguments.library_commit,
        "parameter_set": PARAMETER_SET,
        "date": datetime.date.today().isoformat(),
        "method": "wall clock per call; 32-byte message, empty context, hedged signing where offered; "
                  f"{len(rounds)} interleaved rounds per phase, every library of the phase in each round; median and min over all samples; "
                  "single-thread runs pinned to one CPU, multi-thread signing to 16 CPUs (cpus field)",
        "sessions": sessions,
        "rows": rows_for(libraries, pooled, cpu_sets),
    }
    with open(arguments.output, "w", encoding="utf-8") as handle:
        json.dump(result, handle, indent=2)
        handle.write("\n")


main()

