#!/usr/bin/env python3
"""Writes test/fixtures/acvp_prehash_digests.json: PH(M) of every pre-hash
sigVer case of the ACVP vectors for the SHA-2 parameter sets, so the Solidity
tests can check HashSLH-DSA with pre-hash functions the EVM cannot compute
cheaply (SHA-224, SHA-512/t, SHA-3, SHAKE). Usage: script/acvp_digests.py
[--check]; --check fails when the checked-in file differs."""
import hashlib
import json
import pathlib
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
VECTORS = ROOT.parent / "vectors" / "acvp" / "sigVer"
OUT = ROOT / "test" / "fixtures" / "acvp_prehash_digests.json"
SETS = ["SHA2-128s", "SHA2-128f", "SHA2-192s", "SHA2-192f", "SHA2-256s", "SHA2-256f"]

# Identifier = last arc of the OID 2.16.840.1.101.3.4.2.x (src/PreHash.sol).
PREHASH = {
    "SHA2-256": (1, lambda m: hashlib.sha256(m).digest()),
    "SHA2-384": (2, lambda m: hashlib.sha384(m).digest()),
    "SHA2-512": (3, lambda m: hashlib.sha512(m).digest()),
    "SHA2-224": (4, lambda m: hashlib.sha224(m).digest()),
    "SHA2-512/224": (5, lambda m: hashlib.new("sha512_224", m).digest()),
    "SHA2-512/256": (6, lambda m: hashlib.new("sha512_256", m).digest()),
    "SHA3-224": (7, lambda m: hashlib.sha3_224(m).digest()),
    "SHA3-256": (8, lambda m: hashlib.sha3_256(m).digest()),
    "SHA3-384": (9, lambda m: hashlib.sha3_384(m).digest()),
    "SHA3-512": (10, lambda m: hashlib.sha3_512(m).digest()),
    "SHAKE-128": (11, lambda m: hashlib.shake_128(m).digest(32)),
    "SHAKE-256": (12, lambda m: hashlib.shake_256(m).digest(64)),
}


def main():
    out = {}
    for name in SETS:
        data = json.loads((VECTORS / f"SLH-DSA-{name}.json").read_text())
        cases = {}
        for group in data["testGroups"]:
            if group["preHash"] != "preHash":
                continue
            for test in group["tests"]:
                identifier, function = PREHASH[test["hashAlg"]]
                digest = function(bytes.fromhex(test["message"]))
                cases[f"t{test['tcId']}"] = {"preHash": identifier, "digest": digest.hex()}
        out[name.replace("-", "_")] = cases
    text = json.dumps(out, indent=1, sort_keys=True) + "\n"
    if "--check" in sys.argv:
        if not OUT.exists() or OUT.read_text() != text:
            sys.exit(f"stale: {OUT.relative_to(ROOT)} (run script/acvp_digests.py)")
        return
    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_text(text)


if __name__ == "__main__":
    main()
