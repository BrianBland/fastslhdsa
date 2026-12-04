"""Conformance vectors of the Lean FIPS 205 specification (vectors/formal/)
through the public API: keygen from seeds, deterministic signing bytes,
hedged signatures (verified, since the API draws its own randomness), the
256-byte context error and every verification verdict. Internal-interface
cases (Algorithms 19/20) are not reachable through the public API."""

import json

import pytest

import fastslhdsa
from fastslhdsa import ParameterSet

from conftest import repository_root
from test_acvp import HASH_BY_ACVP_NAME

FORMAL_DIRECTORY = repository_root() / "vectors" / "formal"
FILES = sorted(FORMAL_DIRECTORY.glob("SLH-DSA-*.json")) if FORMAL_DIRECTORY.is_dir() else []


def _load(path):
    with open(path, encoding="utf-8") as handle:
        document = json.load(handle)
    return ParameterSet.from_name(document["parameterSet"]), document


def _edit(signature, edit):
    operation = edit["op"]
    if operation == "none":
        return signature
    if operation == "xor01":
        edited = bytearray(signature)
        edited[edit["index"]] ^= 0x01
        return bytes(edited)
    if operation == "truncate":
        return signature[: edit["index"]]
    assert operation == "append00", operation
    assert edit["index"] == len(signature)
    return signature + b"\0"


def _sign(secret_key, case, context):
    message = bytes.fromhex(case["message"])
    if case["interface"] == "prehash":
        return fastslhdsa.sign_prehash_deterministic(secret_key, message, HASH_BY_ACVP_NAME[case["preHash"]], context=context)
    return fastslhdsa.sign_deterministic(secret_key, message, context=context)


def _verify(public_key, case, signature, context):
    message = bytes.fromhex(case["message"])
    if case["interface"] == "prehash":
        prehash = HASH_BY_ACVP_NAME[case["preHash"]]
        return fastslhdsa.verify_prehash(public_key, message, signature, prehash, context=context)
    return fastslhdsa.verify(public_key, message, signature, context=context)


def test_formal_vectors_present():
    if not FILES:
        pytest.skip(f"no conformance vectors under {FORMAL_DIRECTORY}")
    assert len(FILES) <= len(ParameterSet)


@pytest.mark.parametrize("path", FILES, ids=lambda path: path.stem)
def test_formal(path):
    parameter_set, document = _load(path)
    for case in document["keyGen"]:
        seed = bytes.fromhex(case["skSeed"] + case["skPrf"] + case["pkSeed"])
        public_key, secret_key = fastslhdsa.keygen_from_seed(seed, parameter_set)
        assert public_key.to_bytes().hex() == case["pk"], case["tcId"]
        assert secret_key.export_bytes().hex() == case["sk"], case["tcId"]
    first = document["keyGen"][0]
    public_key, secret_key = fastslhdsa.keygen_from_seed(
        bytes.fromhex(first["skSeed"] + first["skPrf"] + first["pkSeed"]), parameter_set
    )

    signatures, counts = {}, {"deterministic": 0, "hedged": 0, "error": 0, "verdicts": 0}
    for case in document["sigGen"]:
        if case["interface"] == "internal":
            if "signature" in case:
                signatures[case["tcId"]] = bytes.fromhex(case["signature"])
            continue
        context = bytes.fromhex(case["context"])
        if "error" in case:
            assert case["error"] == "context_too_long"
            with pytest.raises(fastslhdsa.ContextTooLongError):
                _sign(secret_key, case, context)
            with pytest.raises(fastslhdsa.ContextTooLongError):
                fastslhdsa.sign(secret_key, bytes.fromhex(case["message"]), context=context)
            counts["error"] += 1
            continue
        expected = bytes.fromhex(case["signature"])
        signatures[case["tcId"]] = expected
        if case["randomness"] is None:
            assert _sign(secret_key, case, context) == expected, case["tcId"]
            counts["deterministic"] += 1
        else:
            assert _verify(public_key, case, expected, context), case["tcId"]
            counts["hedged"] += 1

    for case in document["sigVer"]:
        if case["interface"] == "internal":
            continue
        signature = _edit(signatures[case["sigId"]], case["signatureEdit"])
        case_key = fastslhdsa.PublicKey(parameter_set, bytes.fromhex(case["pk"]))
        context = bytes.fromhex(case["context"])
        if len(context) > fastslhdsa.CONTEXT_BYTES_MAX:
            assert case["valid"] is False
            with pytest.raises(fastslhdsa.ContextTooLongError):
                _verify(case_key, case, signature, context)
        else:
            assert _verify(case_key, case, signature, context) is case["valid"], (case["tcId"], case["reason"])
        counts["verdicts"] += 1
    assert counts["deterministic"] > 0 and counts["verdicts"] > 0, counts
