#!/usr/bin/env python3
"""Generate the unrolled 80-round SHA-512 compression body in SLHDSACore.sol.

The eight 64-bit state lanes stay unpacked in Yul variables rotated at
generation time. Each schedule word W[t] for t = 1..77 is stored pre-doubled
as wt | (wt << 64) in a 16-word circular scratch buffer so sigma0/sigma1
rotations and logical shifts read a single memory word without re-doubling:
  - shr(70, xx) == shr(6, x) and shr(71, yy) == shr(7, y)
  - folded delta-shift chains keep expression stack depth minimal
  - mask (2^64 - 1) and mul64 (2^64 + 1) stay on the stack to avoid
    solc constant-optimizer re-materialization and shrink runtime bytecode.

Run without arguments to rewrite the generated block in place; run with
--check to fail if the file does not match the generator output.
"""

import pathlib
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
from sha512_constants import K

ROOT = pathlib.Path(__file__).resolve().parent.parent
TARGET = ROOT / "src" / "SLHDSACore.sol"
BEGIN = "// generated: sha512 rounds (script/sha512_rounds.py)"
END = "// end generated: sha512 rounds"
BASE_INDENT = " " * 16
LINE_WIDTH = 120
MASK = "0xffffffffffffffff"
MUL64 = "0x010000000000000001"
VARS = ["abcd0", "abcd", "s2", "s3", "efgh0", "efgh", "s6", "s7"]


def ptr(base: str, off: int) -> str:
    return base if off == 0 else f"add({base}, {off})"


def fmt_add(indent: str, lhs: str, rhs: str) -> list[str]:
    one = f"{indent}add({lhs}, {rhs})"
    if len(BASE_INDENT) + len(one) <= LINE_WIDTH:
        return [one]
    return [f"{indent}add(", f"{indent}    {lhs},", f"{indent}    {rhs}", f"{indent})"]


def fmt_t1(indent: str, h: str, k_lit: str, ch: str, sigma1: str) -> list[str]:
    i1 = indent + "    "
    i2 = indent + "        "
    i3 = indent + "            "
    i4 = indent + "                "
    inner_add = f"add({ch}, {sigma1})"
    lines = [
        f"{indent}{h} := add(",
        f"{i1}wt,",
        f"{i1}add(",
        f"{i2}{k_lit},",
        f"{i2}add(",
        f"{i3}{h},",
    ]
    if len(BASE_INDENT) + len(i3) + len(inner_add) <= LINE_WIDTH:
        lines.append(f"{i3}{inner_add}")
    else:
        lines += [
            f"{i3}add(",
            f"{i4}{ch},",
            f"{i4}{sigma1}",
            f"{i3})",
        ]
    lines += [f"{i2})", f"{i1})", f"{indent})"]
    return lines


def fmt_h2(indent: str, h: str, maj: str, sigma0: str, masked: bool) -> list[str]:
    i1 = indent + "    "
    i2 = indent + "        "
    i3 = indent + "            "
    inner_add = f"add({maj}, {sigma0})"
    if masked:
        lines = [f"{indent}{h} := and(", f"{i1}add(", f"{i2}{h},"]
        if len(BASE_INDENT) + len(i2) + len(inner_add) <= LINE_WIDTH:
            lines.append(f"{i2}{inner_add}")
        else:
            lines += [f"{i2}add(", f"{i3}{maj},", f"{i3}{sigma0}", f"{i2})"]
        lines += [f"{i1}),", f"{i1}mask", f"{indent})"]
        return lines
    lines = [f"{indent}{h} := add(", f"{i1}{h},"]
    if len(BASE_INDENT) + len(i1) + len(inner_add) <= LINE_WIDTH:
        lines.append(f"{i1}{inner_add}")
    else:
        lines += [f"{i1}add(", f"{i2}{maj},", f"{i2}{sigma0}", f"{i1})"]
    lines.append(f"{indent})")
    return lines


def round_lines(t: int, indent: str, wt_lines: list[str]) -> list[str]:
    a, b, c, d, e, f, g, h = (VARS[(i - t) % 8] for i in range(8))
    inner = indent + "    "
    ch = f"xor({g}, and({e}, xor({f}, {g})))"
    sigma1 = "shr(14, xor(ee, shr(4, xor(ee, shr(23, ee)))))"
    sigma0 = "shr(28, xor(aa, shr(6, xor(aa, shr(5, aa)))))"
    maj = f"or(and({a}, {b}), and({c}, or({a}, {b})))"

    out = [f"{indent}{{"]
    out += [f"{inner}{line}" for line in wt_lines]
    out.append(f"{inner}let ee := mul({e}, mul64)")
    out += fmt_t1(inner, h, f"0x{K[t]:016x}", ch, sigma1)
    out.append(f"{indent}}}")
    if t < 79:
        out.append(f"{indent}{d} := and(add({d}, {h}), mask)")
    else:
        out.append(f"{indent}{d} := add({d}, {h})")
    out.append(f"{indent}{{")
    out.append(f"{inner}let aa := mul({a}, mul64)")
    out += fmt_h2(inner, h, maj, sigma0, t < 79)
    out.append(f"{indent}}}")
    return out


def generated() -> str:
    lines = [
        BEGIN,
        f"let mask := {MASK}",
        f"let mul64 := {MUL64}",
        "let s3 := and(abcd0, mask)",
        "let s2 := shr(192, shl(128, abcd0))",
        "abcd := shr(192, shl(64, abcd0))",
        "abcd0 := shr(192, abcd0)",
        "let s7 := and(efgh0, mask)",
        "let s6 := shr(192, shl(128, efgh0))",
        "efgh := shr(192, shl(64, efgh0))",
        "efgh0 := shr(192, efgh0)",
    ]

    for grp in range(4):
        lines.append("{")
        lines.append(f"    let blk := mload({ptr('blockPtr', 32 * grp)})")
        for j in range(4):
            t = 4 * grp + j
            if j == 0:
                wt_expr = "shr(192, blk)"
            elif j == 1:
                wt_expr = "and(shr(128, blk), mask)"
            elif j == 2:
                wt_expr = "and(shr(64, blk), mask)"
            else:
                wt_expr = "and(blk, mask)"
            if t == 0:
                # W[0] is only ever read as W[t-16] at t=16, never by sigma0/sigma1.
                wt_lines = [f"let wt := {wt_expr}", f"mstore({ptr('w', 0)}, wt)"]
            else:
                wt_lines = [
                    f"let wt := {wt_expr}",
                    f"mstore({ptr('w', 32 * t)}, mul(wt, mul64))",
                ]
            lines += round_lines(t, "    ", wt_lines)
        lines.append("}")

    for t in range(16, 80):
        p_off = 32 * (t % 16)
        o2 = 32 * ((t - 2) % 16)
        o7 = 32 * ((t - 7) % 16)
        o15 = 32 * ((t - 15) % 16)
        wt_lines = [
            f"let xx := mload({ptr('w', o2)})",
            f"let s1 := add(shr(19, xor(xx, shr(42, xor(xx, shr(9, xx))))), mload({ptr('w', o7)}))",
            f"let yy := mload({ptr('w', o15)})",
        ]
        s0 = "shr(1, xor(yy, shr(7, xor(yy, shr(63, yy)))))"
        if t < 78:
            wt_lines.append(f"let p := {ptr('w', p_off)}")
            wt_lines.append(f"let wt := and(add(s1, add({s0}, mload(p))), mask)")
            wt_lines.append("mstore(p, mul(wt, mul64))")
        else:
            # W[78] and W[79] are never read by later schedule expansions.
            wt_lines.append(f"let wt := add(s1, add({s0}, mload({ptr('w', p_off)})))")
        lines += round_lines(t, "", wt_lines)

    lines.append("abcd := or(or(shl(192, abcd0), shl(128, abcd)), or(shl(64, s2), s3))")
    lines.append("efgh := or(or(shl(192, efgh0), shl(128, efgh)), or(shl(64, s6), s7))")
    lines.append(END)
    return "\n".join(BASE_INDENT + line for line in lines)


def rewrite(source: str) -> str:
    start = source.index(BASE_INDENT + BEGIN)
    end = source.index(END, start) + len(END)
    return source[:start] + generated() + source[end:]


def main() -> int:
    source = TARGET.read_text()
    updated = rewrite(source)
    if "--check" in sys.argv[1:]:
        if updated != source:
            print(
                f"{TARGET} is out of date; run solidity/script/sha512_rounds.py",
                file=sys.stderr,
            )
            return 1
        return 0
    TARGET.write_text(updated)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
