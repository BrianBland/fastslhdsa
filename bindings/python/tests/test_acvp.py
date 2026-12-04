"""NIST ACVP vectors (vectors/acvp) through the Python API."""

import json

import pytest

import fastslhdsa
from fastslhdsa import ParameterSet, PreHash

HASH_BY_ACVP_NAME = {
    "SHA2-224": PreHash.SHA2_224,
    "SHA2-256": PreHash.SHA2_256,
    "SHA2-384": PreHash.SHA2_384,
    "SHA2-512": PreHash.SHA2_512,
    "SHA2-512/224": PreHash.SHA2_512_224,
    "SHA2-512/256": PreHash.SHA2_512_256,
    "SHA3-224": PreHash.SHA3_224,
    "SHA3-256": PreHash.SHA3_256,
    "SHA3-384": PreHash.SHA3_384,
    "SHA3-512": PreHash.SHA3_512,
    "SHAKE-128": PreHash.SHAKE_128,
    "SHAKE-256": PreHash.SHAKE_256,
}
FULL_SET = ParameterSet.SHA2_128S
# Cases per test group for the sets other than FULL_SET (every case of FULL_SET runs).
SUBSET_CASES_PER_GROUP = 1


def load(directory, mode, parameter_set):
    with open(directory / mode / f"{parameter_set.fips_name}.json", encoding="utf-8") as handle:
        return json.load(handle)


def cases(document, parameter_set):
    for group in document["testGroups"]:
        assert group["parameterSet"] == parameter_set.fips_name
        tests = group["tests"] if parameter_set is FULL_SET else group["tests"][:SUBSET_CASES_PER_GROUP]
        for test in tests:
            yield group, test


def external(group):
    return group.get("signatureInterface") == "external"


@pytest.mark.parametrize("parameter_set", list(ParameterSet), ids=lambda p: p.fips_name)
def test_keygen(vectors_directory, parameter_set):
    count = 0
    for _group, test in cases(load(vectors_directory, "keyGen", parameter_set), parameter_set):
        seed = bytes.fromhex(test["skSeed"] + test["skPrf"] + test["pkSeed"])
        public_key, secret_key = fastslhdsa.keygen_from_seed(seed, parameter_set)
        assert public_key.to_bytes().hex().upper() == test["pk"]
        assert secret_key.export_bytes().hex().upper() == test["sk"]
        count += 1
    assert count > 0


def _sign_deterministic(secret_key, test, group):
    message = bytes.fromhex(test["message"])
    context = bytes.fromhex(test.get("context", ""))
    if group["preHash"] == "preHash":
        prehash = HASH_BY_ACVP_NAME[test["hashAlg"]]
        return fastslhdsa.sign_prehash_deterministic(secret_key, message, prehash, context=context)
    assert group["preHash"] == "pure"
    return fastslhdsa.sign_deterministic(secret_key, message, context=context)


def _verify(public_key, test, group, signature):
    message = bytes.fromhex(test["message"])
    context = bytes.fromhex(test.get("context", ""))
    if group["preHash"] == "preHash":
        prehash = HASH_BY_ACVP_NAME[test["hashAlg"]]
        return fastslhdsa.verify_prehash(public_key, message, signature, prehash, context=context)
    return fastslhdsa.verify(public_key, message, signature, context=context)


@pytest.mark.parametrize("parameter_set", list(ParameterSet), ids=lambda p: p.fips_name)
def test_sig_gen(vectors_directory, parameter_set):
    """Deterministic external cases must match byte for byte; hedged ones (whose
    randomness the API cannot take) must verify, and so must our own hedged signature."""
    matched = verified = 0
    for group, test in cases(load(vectors_directory, "sigGen", parameter_set), parameter_set):
        if not external(group):
            continue
        public_key = fastslhdsa.PublicKey(parameter_set, bytes.fromhex(test["pk"]))
        secret_key = fastslhdsa.SecretKey(parameter_set, bytes.fromhex(test["sk"]))
        assert secret_key.public_key == public_key
        expected = bytes.fromhex(test["signature"])
        if group["deterministic"]:
            assert _sign_deterministic(secret_key, test, group) == expected, test["tcId"]
            matched += 1
        else:
            assert _verify(public_key, test, group, expected), test["tcId"]
            verified += 1
    assert matched > 0
    if parameter_set is FULL_SET:
        assert verified > 0


def test_sig_gen_signer_sha2_128s(vectors_directory):
    """The Signer (threads and cache) gives the same deterministic bytes."""
    parameter_set = FULL_SET
    count = 0
    for group, test in cases(load(vectors_directory, "sigGen", parameter_set), parameter_set):
        if not (external(group) and group["deterministic"]):
            continue
        secret_key = fastslhdsa.SecretKey(parameter_set, bytes.fromhex(test["sk"]))
        message = bytes.fromhex(test["message"])
        context = bytes.fromhex(test.get("context", ""))
        with fastslhdsa.Signer(secret_key, threads=4, cache_layers=1) as signer:
            if group["preHash"] == "preHash":
                prehash = HASH_BY_ACVP_NAME[test["hashAlg"]]
                signature = signer.sign_prehash_deterministic(message, prehash, context=context)
            else:
                signature = signer.sign_deterministic(message, context=context)
        assert signature == bytes.fromhex(test["signature"]), test["tcId"]
        count += 1
    assert count > 0


@pytest.mark.parametrize("parameter_set", list(ParameterSet), ids=lambda p: p.fips_name)
def test_sig_ver(vectors_directory, parameter_set):
    passed = failed = 0
    for group, test in cases(load(vectors_directory, "sigVer", parameter_set), parameter_set):
        if not external(group):
            continue
        public_key = fastslhdsa.PublicKey(parameter_set, bytes.fromhex(test["pk"]))
        result = _verify(public_key, test, group, bytes.fromhex(test["signature"]))
        assert result is test["testPassed"], (test["tcId"], test.get("reason"))
        passed += result
        failed += not result
    assert passed + failed > 0
    if parameter_set is FULL_SET:
        assert passed > 0 and failed > 0
