#!/usr/bin/env python3
"""Splits ACVP-Server SLH-DSA internalProjection.json files per parameter set.

usage: vectors/acvp/split.py <dir with SLH-DSA-{keyGen,sigGen,sigVer}-FIPS205/>

Writes vectors/acvp/<mode>/<parameterSet>.json with the vector set header
and only that parameter set's test groups. Drops the "deferred" field only.
"""
import json
import pathlib
import sys

MODES = ("keyGen", "sigGen", "sigVer")


def main() -> None:
    source = pathlib.Path(sys.argv[1])
    target = pathlib.Path(__file__).resolve().parent
    for mode in MODES:
        document = json.loads((source / f"SLH-DSA-{mode}-FIPS205" / "internalProjection.json").read_text())
        header = {key: value for key, value in document.items() if key != "testGroups"}
        by_set: dict[str, list] = {}
        for group in document["testGroups"]:
            for test in group["tests"]:
                test.pop("deferred", None)
            by_set.setdefault(group["parameterSet"], []).append(group)
        (target / mode).mkdir(exist_ok=True)
        for parameter_set, groups in sorted(by_set.items()):
            out = dict(header, testGroups=groups)
            path = target / mode / f"{parameter_set}.json"
            path.write_text(json.dumps(out, separators=(",", ":")) + "\n")


if __name__ == "__main__":
    main()
