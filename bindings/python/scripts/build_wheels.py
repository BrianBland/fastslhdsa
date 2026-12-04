#!/usr/bin/env python3
"""Builds every platform wheel and the sdist from a prebuilt dist tree, without Zig.

  scripts/build_wheels.py --dist ../../zig-out/dist --out dist/python [--twine-check]

The dist tree is laid out like zig-out/dist/<target>/lib (zig build dist). One
wheel per target in TARGETS; the output is byte-for-byte reproducible
(fixed timestamps, sorted entries; SOURCE_DATE_EPOCH overrides the timestamp).
"""

from __future__ import annotations

import argparse
import subprocess
import sys
from pathlib import Path

PROJECT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT / "build_backend"))

import fastslhdsa_build  # noqa: E402

TARGETS = tuple(fastslhdsa_build.ZIG_TARGET_QUERY)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--dist", required=True, type=Path, help="zig-out/dist directory")
    parser.add_argument("--out", required=True, type=Path, help="output directory")
    parser.add_argument("--twine-check", action="store_true", help="run twine check on the results")
    arguments = parser.parse_args()
    arguments.out.mkdir(parents=True, exist_ok=True)
    names = []
    for target in TARGETS:
        library = fastslhdsa_build.dist_library(arguments.dist, target)
        names.append(fastslhdsa_build.write_wheel(arguments.out, target, library))
    names.append(fastslhdsa_build.build_sdist(str(arguments.out)))
    for name in names:
        print(arguments.out / name)
    if arguments.twine_check:
        subprocess.run([sys.executable, "-m", "twine", "check", "--strict"] + [str(arguments.out / n) for n in names], check=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
