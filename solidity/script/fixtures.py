#!/usr/bin/env python3
"""Signature fixtures from the fastslhdsa C library (the Zig implementation
behind include/fastslhdsa.h), for the Solidity tests.

  script/fixtures.py write            regenerate test/fixtures/<set>.json
  script/fixtures.py sign SET SEED    one fresh case as ABI-encoded hex, for vm.ffi

Build the library first from the repository root:
  zig build lib -Doptimize=ReleaseFast
The library path defaults to ../zig-out/lib/libfastslhdsa.so (override with
FASTSLHDSA_LIB). Cases are deterministic: keys come from
fastslhdsa_keygen_from_seed and signatures from the deterministic variant, all
seeded from SHA-256 of a counter, so regeneration reproduces the files."""
import ctypes
import hashlib
import json
import os
import pathlib
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
LIB = os.environ.get("FASTSLHDSA_LIB", str(ROOT.parent / "zig-out" / "lib" / "libfastslhdsa.so"))
FIXTURES = ROOT / "test" / "fixtures"
PREHASH_SHA2_256 = 1
CONTEXT_BYTES_MAX = 255

# name: (C ABI param id, pure cases, SHA-256 pre-hash cases)
SETS = {
    "SHA2-128s": (1, 16, 4),
    "SHA2-128f": (2, 4, 1),
    "SHA2-192s": (3, 2, 1),
    "SHA2-192f": (4, 2, 0),
    "SHA2-256s": (5, 2, 1),
    "SHA2-256f": (6, 2, 0),
}


class Library:
    def __init__(self, path):
        self.lib = ctypes.CDLL(path)
        u8p = ctypes.c_char_p
        size = ctypes.c_size_t
        self.lib.fastslhdsa_keygen_from_seed.argtypes = [ctypes.c_int32, u8p, size, u8p, size, u8p, size]
        self.lib.fastslhdsa_sign_deterministic.argtypes = [
            ctypes.c_int32, u8p, size, u8p, size, u8p, size, u8p, size, ctypes.POINTER(size)]
        self.lib.fastslhdsa_sign_prehash_deterministic.argtypes = [
            ctypes.c_int32, ctypes.c_int32, u8p, size, u8p, size, u8p, size, u8p, size, ctypes.POINTER(size)]
        self.lib.fastslhdsa_verify.argtypes = [ctypes.c_int32, u8p, size, u8p, size, u8p, size, u8p, size]
        self.lib.fastslhdsa_verify_prehash.argtypes = [
            ctypes.c_int32, ctypes.c_int32, u8p, size, u8p, size, u8p, size, u8p, size]
        for name in ["public_key_bytes", "secret_key_bytes", "signature_bytes", "seed_bytes"]:
            getattr(self.lib, f"fastslhdsa_{name}").restype = size
            getattr(self.lib, f"fastslhdsa_{name}").argtypes = [ctypes.c_int32]

    def keypair(self, param, seed):
        pk_len = self.lib.fastslhdsa_public_key_bytes(param)
        sk_len = self.lib.fastslhdsa_secret_key_bytes(param)
        seed = seed[: self.lib.fastslhdsa_seed_bytes(param)]
        pk = ctypes.create_string_buffer(pk_len)
        sk = ctypes.create_string_buffer(sk_len)
        status = self.lib.fastslhdsa_keygen_from_seed(param, seed, len(seed), pk, pk_len, sk, sk_len)
        assert status == 0, status
        return pk.raw, sk.raw

    def sign(self, param, sk, message, context, prehash):
        capacity = self.lib.fastslhdsa_signature_bytes(param)
        sig = ctypes.create_string_buffer(capacity)
        written = ctypes.c_size_t(0)
        if prehash:
            status = self.lib.fastslhdsa_sign_prehash_deterministic(
                param, PREHASH_SHA2_256, sk, len(sk), message, len(message), context, len(context), sig, capacity,
                ctypes.byref(written))
        else:
            status = self.lib.fastslhdsa_sign_deterministic(
                param, sk, len(sk), message, len(message), context, len(context), sig, capacity, ctypes.byref(written))
        assert status == 0, status
        assert written.value == capacity
        return sig.raw

    def verify(self, param, pk, message, context, sig, prehash):
        if prehash:
            return self.lib.fastslhdsa_verify_prehash(
                param, PREHASH_SHA2_256, pk, len(pk), message, len(message), context, len(context), sig, len(sig)) == 0
        return self.lib.fastslhdsa_verify(param, pk, len(pk), message, len(message), context, len(context), sig,
                                          len(sig)) == 0


def stream(label, counter):
    """96 deterministic bytes for (label, counter)."""
    out = b""
    for block in range(3):
        out += hashlib.sha256(f"fastslhdsa-solidity-fixtures/{label}/{counter}/{block}".encode()).digest()
    return out


def make_case(lib, name, index, prehash):
    param = SETS[name][0]
    entropy = stream(name, index)
    pk, sk = lib.keypair(param, entropy)
    # Lengths cover the edges: empty message, empty and 255-byte contexts, and
    # a 32-byte message with an empty context (the ERC-7913 entry point).
    message_bytes = [0, 1, 32, 200][index % 4] if index < 8 else entropy[0] % 160
    context_bytes = [0, CONTEXT_BYTES_MAX, 0, 32][index % 4] if index < 8 else entropy[1]
    message = stream(name + "/message", index)[:message_bytes] * (1 + message_bytes // 96)
    message = message[:message_bytes]
    context = (stream(name + "/context", index) * 3)[:context_bytes]
    sig = lib.sign(param, sk, message, context, prehash)
    assert lib.verify(param, pk, message, context, sig, prehash)
    return {"pk": "0x" + pk.hex(), "message": "0x" + message.hex(), "context": "0x" + context.hex(),
            "signature": "0x" + sig.hex(), "prehash": 1 if prehash else 0}


def write(lib):
    FIXTURES.mkdir(parents=True, exist_ok=True)
    for name, (_, pure, prehashed) in SETS.items():
        cases = [make_case(lib, name, i, False) for i in range(pure)]
        cases += [make_case(lib, name, pure + i, True) for i in range(prehashed)]
        path = FIXTURES / f"{name}.json"
        path.write_text(json.dumps({"cases": cases}, indent=1) + "\n")


def sign(lib, name, seed):
    """ABI encoding of (bytes pk, bytes message, bytes context, bytes signature)."""
    case = make_case(lib, name, 1000 + int(seed), False)
    fields = [bytes.fromhex(case[key][2:]) for key in ["pk", "message", "context", "signature"]]
    head = b""
    tail = b""
    offset = 32 * len(fields)
    for field in fields:
        head += (offset + len(tail)).to_bytes(32, "big")
        padded = field + b"\0" * (-len(field) % 32)
        tail += len(field).to_bytes(32, "big") + padded
    sys.stdout.write("0x" + (head + tail).hex())


def main():
    lib = Library(LIB)
    if sys.argv[1:2] == ["write"]:
        write(lib)
    elif sys.argv[1:2] == ["sign"] and len(sys.argv) == 4:
        sign(lib, sys.argv[2], sys.argv[3])
    else:
        sys.exit(__doc__)


if __name__ == "__main__":
    main()
