#!/usr/bin/env python3
"""Writes the body of sha512Rounds in src/SLHDSACore.sol between its
"generated: sha512 rounds" markers: the 80 SHA-512 rounds unrolled with the
round constants as literals (script/sha512_constants.py computes them).
Usage: script/sha512_rounds.py [--check] from solidity/."""
import pathlib
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
from sha512_constants import K  # noqa: E402

ROOT = pathlib.Path(__file__).resolve().parent.parent
CORE = ROOT / "src" / "SLHDSACore.sol"
BEGIN = "// generated: sha512 rounds (script/sha512_rounds.py)"
END = "// end generated: sha512 rounds"
INDENT = " " * 16


def round_lines(t):
    return [
        "{",
        "    let e := shr(192, efgh)",
        "    let ee := or(e, shl(64, e))",
        "    let g := shr(192, shl(128, efgh))",
        "    let bigSigma1 := xor(xor(shr(14, ee), shr(18, ee)), shr(41, ee))",
        "    let choose := xor(g, and(e, xor(shr(192, shl(64, efgh)), g)))",
        f"    let t1 := add(add(add(efgh, bigSigma1), choose), add(0x{K[t]:016x}, mload(add(w, {32 * t}))))",
        "    let a := shr(192, abcd)",
        "    let aa := or(a, shl(64, a))",
        "    let b := shr(192, shl(64, abcd))",
        "    let bigSigma0 := xor(xor(shr(28, aa), shr(34, aa)), shr(39, aa))",
        "    let t2 := add(bigSigma0, or(and(a, b), and(shr(192, shl(128, abcd)), or(a, b))))",
        "    efgh := or(shl(192, add(abcd, t1)), shr(64, efgh))",
        "    abcd := or(shl(192, add(t1, t2)), shr(64, abcd))",
        "}",
    ]


def generated():
    lines = [BEGIN, "abcd := abcd0", "efgh := efgh0"]
    for t in range(80):
        lines += round_lines(t)
    lines.append(END)
    return "\n".join(INDENT + line for line in lines)


def main():
    source = CORE.read_text()
    start = source.index(INDENT + BEGIN)
    end = source.index(END, start) + len(END)
    updated = source[:start] + generated() + source[end:]
    if "--check" in sys.argv:
        if updated != source:
            sys.exit("stale: src/SLHDSACore.sol rounds (run script/sha512_rounds.py)")
        return
    CORE.write_text(updated)


if __name__ == "__main__":
    main()
