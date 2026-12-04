#!/usr/bin/env python3
"""Prints the SHA-512 constants (FIPS 180-4 section 4.2.3 and 5.3.5) in the
packed form src/SLHDSACore.sol uses: the 80 round constants four to a 256-bit
word, and the initial hash value as two words (a, b, c, d) and (e, f, g, h).
Computed exactly from the primes with integer roots."""
from math import isqrt


def primes(count):
    found = []
    candidate = 2
    while len(found) < count:
        if all(candidate % p for p in found):
            found.append(candidate)
        candidate += 1
    return found


def icbrt(x):
    low, high = 0, 1 << ((x.bit_length() + 2) // 3 + 1)
    while low < high:
        mid = (low + high + 1) // 2
        if mid ** 3 <= x:
            low = mid
        else:
            high = mid - 1
    return low


MASK = (1 << 64) - 1
K = [icbrt(p << 192) & MASK for p in primes(80)]
IV = [isqrt(p << 128) & MASK for p in primes(8)]


def packed(words):
    return "0x" + "".join(f"{w:016x}" for w in words)


if __name__ == "__main__":
    assert K[0] == 0x428A2F98D728AE22 and K[79] == 0x6C44198C4A475817
    assert IV[0] == 0x6A09E667F3BCC908 and IV[7] == 0x5BE0CD19137E2179
    print("iv_abcd", packed(IV[:4]))
    print("iv_efgh", packed(IV[4:]))
    for i in range(0, 80, 4):
        print(f"k{i // 4}", packed(K[i:i + 4]))
