"""Round trips for every parameter set and every misuse case."""

import copy
import json
import os
import pickle
import sys
import threading
from pathlib import Path

import pytest

import fastslhdsa
from fastslhdsa import ParameterSet, PreHash

MESSAGE = b"fastslhdsa test message"
CONTEXT = b"context"


@pytest.fixture(scope="module")
def pair():
    return fastslhdsa.keygen()


def test_installed_package_is_not_the_source_tree():
    source = Path(__file__).resolve().parent.parent / "src"
    assert source not in Path(fastslhdsa.__file__).resolve().parents
    assert fastslhdsa.__version__ == fastslhdsa.library_version()


def test_parameter_sets():
    assert len(ParameterSet) == 12
    assert fastslhdsa.DEFAULT_PARAMETER_SET is ParameterSet.SHA2_128S
    assert ParameterSet.SHA2_128S.fips_name == "SLH-DSA-SHA2-128s"
    assert ParameterSet.SHA2_128S.signature_bytes == 7856
    assert ParameterSet.SHAKE_256F.public_key_bytes == 64
    assert ParameterSet.from_name("SLH-DSA-SHAKE-192f") is ParameterSet.SHAKE_192F
    with pytest.raises(fastslhdsa.InvalidArgumentError):
        ParameterSet.from_name("SLH-DSA-SHA2-128S")
    assert len(PreHash) == 12


@pytest.mark.parametrize("parameter_set", list(ParameterSet), ids=lambda p: p.fips_name)
def test_round_trip_every_set(parameter_set):
    public_key, secret_key = fastslhdsa.keygen(parameter_set)
    assert len(public_key) == parameter_set.public_key_bytes
    signature = fastslhdsa.sign(secret_key, MESSAGE, context=CONTEXT)
    assert isinstance(signature, fastslhdsa.Signature)
    assert len(signature) == parameter_set.signature_bytes
    assert fastslhdsa.verify(public_key, MESSAGE, signature, context=CONTEXT)
    assert not fastslhdsa.verify(public_key, MESSAGE, signature)
    deterministic = fastslhdsa.sign_deterministic(secret_key, MESSAGE)
    assert deterministic == fastslhdsa.sign_deterministic(secret_key, MESSAGE)
    prehashed = fastslhdsa.sign_prehash(secret_key, MESSAGE, PreHash.SHA2_256)
    assert fastslhdsa.verify_prehash(public_key, MESSAGE, prehashed, PreHash.SHA2_256)
    assert not fastslhdsa.verify(public_key, MESSAGE, prehashed)
    with fastslhdsa.Signer(secret_key, threads=2, cache_layers=0) as signer:
        assert signer.public_key == public_key
        assert signer.sign_deterministic(MESSAGE) == deterministic
        assert public_key.verify(MESSAGE, signer.sign(MESSAGE, context=CONTEXT), context=CONTEXT)
        assert public_key.verify_prehash(MESSAGE, signer.sign_prehash(MESSAGE, PreHash.SHAKE_256), PreHash.SHAKE_256)
        assert signer.sign_prehash_deterministic(MESSAGE, PreHash.SHA3_256) == fastslhdsa.sign_prehash_deterministic(
            secret_key, MESSAGE, PreHash.SHA3_256
        )


def test_signer_full_cache_and_threads(pair):
    public_key, secret_key = pair
    expected = fastslhdsa.sign_deterministic(secret_key, MESSAGE, context=CONTEXT)
    for threads in (0, 1, 4):
        with fastslhdsa.Signer(secret_key, threads=threads) as signer:
            assert signer.sign_deterministic(MESSAGE, context=CONTEXT) == expected


def test_hedged_signatures_differ_and_verify(pair):
    public_key, secret_key = pair
    first = fastslhdsa.sign(secret_key, MESSAGE)
    second = fastslhdsa.sign(secret_key, MESSAGE)
    assert first != second
    assert fastslhdsa.verify(public_key, MESSAGE, first)
    assert fastslhdsa.verify(public_key, MESSAGE, second)
    with fastslhdsa.Signer(secret_key, threads=1, cache_layers=0) as signer:
        third, fourth = signer.sign(MESSAGE), signer.sign(MESSAGE)
    assert third != fourth and len({first, second, third, fourth}) == 4
    assert fastslhdsa.verify(public_key, MESSAGE, third) and fastslhdsa.verify(public_key, MESSAGE, fourth)


def test_bytes_like_inputs(pair):
    public_key, secret_key = pair
    expected = fastslhdsa.sign_deterministic(secret_key, MESSAGE, context=CONTEXT)
    for message in (bytearray(MESSAGE), memoryview(MESSAGE), memoryview(bytearray(MESSAGE))):
        assert fastslhdsa.sign_deterministic(secret_key, message, context=bytearray(CONTEXT)) == expected
    strided = memoryview(bytes(b for c in MESSAGE for b in (c, 0)))[::2]
    assert not strided.c_contiguous
    assert fastslhdsa.sign_deterministic(secret_key, strided, context=CONTEXT) == expected
    assert fastslhdsa.verify(public_key, bytearray(MESSAGE), bytearray(expected), context=memoryview(CONTEXT))
    assert fastslhdsa.verify(public_key, MESSAGE, memoryview(expected), context=CONTEXT)
    empty = fastslhdsa.sign(secret_key, b"")
    assert fastslhdsa.verify(public_key, bytearray(), empty, context=memoryview(b""))


def test_key_import_and_export(pair):
    public_key, secret_key = pair
    again = fastslhdsa.SecretKey.from_bytes(ParameterSet.SHA2_128S, secret_key.export_bytes())
    assert again == secret_key and again.public_key == public_key
    assert fastslhdsa.PublicKey.from_bytes(ParameterSet.SHA2_128S, bytes(public_key)) == public_key
    assert pickle.loads(pickle.dumps(public_key)) == public_key
    assert hash(public_key) == hash(fastslhdsa.PublicKey(ParameterSet.SHA2_128S, public_key.to_bytes()))


# ------------------------------------------------------------- misuse


def test_wrong_lengths(pair):
    public_key, secret_key = pair
    with pytest.raises(fastslhdsa.InvalidLengthError) as error:
        fastslhdsa.keygen_from_seed(bytes(47))
    assert error.value.status == -3 and error.value.status_string
    with pytest.raises(fastslhdsa.InvalidLengthError):
        fastslhdsa.SecretKey(ParameterSet.SHA2_128S, secret_key.export_bytes()[:-1])
    with pytest.raises(fastslhdsa.InvalidLengthError):
        fastslhdsa.SecretKey(ParameterSet.SHA2_192S, secret_key.export_bytes())
    with pytest.raises(fastslhdsa.InvalidLengthError):
        fastslhdsa.PublicKey(ParameterSet.SHA2_128S, bytes(public_key) + b"\0")
    with pytest.raises(fastslhdsa.InvalidLengthError):
        fastslhdsa.PublicKey(ParameterSet.SHA2_256S, bytes(public_key))
    assert isinstance(error.value, ValueError)


def test_inconsistent_secret_key(pair):
    _public_key, secret_key = pair
    raw = bytearray(secret_key.export_bytes())
    raw[-1] ^= 1
    with pytest.raises(fastslhdsa.InvalidKeyError) as error:
        fastslhdsa.SecretKey(ParameterSet.SHA2_128S, raw)
    assert error.value.status == -6


def test_swapped_and_raw_types(pair):
    public_key, secret_key = pair
    signature = fastslhdsa.sign(secret_key, MESSAGE)
    with pytest.raises(TypeError):
        fastslhdsa.sign(public_key, MESSAGE)
    with pytest.raises(TypeError):
        fastslhdsa.sign(secret_key.export_bytes(), MESSAGE)
    with pytest.raises(TypeError):
        fastslhdsa.verify(secret_key, MESSAGE, signature)
    with pytest.raises(TypeError):
        fastslhdsa.verify(bytes(public_key), MESSAGE, signature)
    with pytest.raises(TypeError):
        fastslhdsa.verify(public_key, MESSAGE, secret_key)
    with pytest.raises(TypeError):
        fastslhdsa.verify(public_key, MESSAGE, public_key)
    with pytest.raises(TypeError):
        fastslhdsa.sign(secret_key, "text is not bytes")
    with pytest.raises(TypeError):
        fastslhdsa.sign(secret_key, MESSAGE, context="text")
    with pytest.raises(TypeError):
        fastslhdsa.keygen(1)
    with pytest.raises(TypeError):
        fastslhdsa.sign_prehash(secret_key, MESSAGE, 1)
    with pytest.raises(TypeError):
        fastslhdsa.SecretKey(ParameterSet.SHA2_128S, secret_key)
    with pytest.raises(TypeError):
        fastslhdsa.PublicKey(ParameterSet.SHA2_128S, secret_key)
    with pytest.raises(TypeError):
        fastslhdsa.Signer(secret_key.export_bytes())


def test_context_bounds(pair):
    public_key, secret_key = pair
    longest = bytes(fastslhdsa.CONTEXT_BYTES_MAX)
    signature = fastslhdsa.sign(secret_key, MESSAGE, context=longest)
    assert fastslhdsa.verify(public_key, MESSAGE, signature, context=longest)
    too_long = longest + b"\0"
    for call in (
        lambda: fastslhdsa.sign(secret_key, MESSAGE, context=too_long),
        lambda: fastslhdsa.sign_deterministic(secret_key, MESSAGE, context=too_long),
        lambda: fastslhdsa.sign_prehash(secret_key, MESSAGE, PreHash.SHA2_512, context=too_long),
        lambda: fastslhdsa.verify(public_key, MESSAGE, signature, context=too_long),
        lambda: fastslhdsa.verify_prehash(public_key, MESSAGE, signature, PreHash.SHA2_512, context=too_long),
    ):
        with pytest.raises(fastslhdsa.ContextTooLongError) as error:
            call()
        assert error.value.status == -5
    with fastslhdsa.Signer(secret_key, threads=1, cache_layers=0) as signer:
        with pytest.raises(fastslhdsa.ContextTooLongError):
            signer.sign(MESSAGE, context=too_long)


def test_tampering_returns_false(pair):
    public_key, secret_key = pair
    signature = fastslhdsa.sign(secret_key, MESSAGE, context=CONTEXT)
    flipped = bytearray(signature)
    flipped[100] ^= 0x10
    assert not fastslhdsa.verify(public_key, MESSAGE, flipped, context=CONTEXT)
    assert not fastslhdsa.verify(public_key, MESSAGE + b"!", signature, context=CONTEXT)
    assert not fastslhdsa.verify(public_key, MESSAGE, signature, context=CONTEXT + b"!")
    for wrong_length in (b"", signature[:-1], signature + b"\0", bytes(100)):
        assert fastslhdsa.verify(public_key, MESSAGE, wrong_length, context=CONTEXT) is False
    other_public_key, _ = fastslhdsa.keygen()
    assert not fastslhdsa.verify(other_public_key, MESSAGE, signature, context=CONTEXT)
    same_length_other_set = fastslhdsa.PublicKey(ParameterSet.SHAKE_128S, bytes(public_key))
    assert not fastslhdsa.verify(same_length_other_set, MESSAGE, signature, context=CONTEXT)
    prehashed = fastslhdsa.sign_prehash(secret_key, MESSAGE, PreHash.SHA2_384)
    assert not fastslhdsa.verify_prehash(public_key, MESSAGE, prehashed, PreHash.SHA2_512)


def test_secret_key_is_redacted():
    _public_key, secret_key = fastslhdsa.keygen()
    secret_hex = secret_key.export_bytes().hex()
    for text in (repr(secret_key), str(secret_key), f"{secret_key}", "%s" % (secret_key,)):
        assert "redacted" in text and secret_hex[:16] not in text and secret_hex[-16:] not in text
    with pytest.raises(TypeError):
        pickle.dumps(secret_key)
    with pytest.raises(TypeError):
        copy.copy(secret_key)
    with pytest.raises(TypeError):
        copy.deepcopy(secret_key)
    with pytest.raises(TypeError):
        json.dumps({"key": secret_key})
    with pytest.raises(TypeError):
        bytes(secret_key)
    with pytest.raises(TypeError):
        hash(secret_key)


def test_zeroize_wipes_and_closes():
    public_key, secret_key = fastslhdsa.keygen()
    buffer = secret_key._buffer
    assert any(buffer.raw)
    with secret_key:
        assert fastslhdsa.verify(public_key, MESSAGE, fastslhdsa.sign(secret_key, MESSAGE))
    assert secret_key.closed and buffer.raw == bytes(len(buffer))
    assert "closed" in repr(secret_key)
    secret_key.zeroize()
    for call in (
        lambda: fastslhdsa.sign(secret_key, MESSAGE),
        lambda: fastslhdsa.sign_deterministic(secret_key, MESSAGE),
        lambda: secret_key.export_bytes(),
        lambda: fastslhdsa.Signer(secret_key),
    ):
        with pytest.raises(fastslhdsa.ClosedError):
            call()


def test_signer_use_after_close(pair):
    _public_key, secret_key = pair
    signer = fastslhdsa.Signer(secret_key, threads=2, cache_layers=0)
    memory = signer._memory
    signer.close()
    signer.close()
    assert signer.closed and memory.raw == bytes(len(memory))
    for call in (
        lambda: signer.sign(MESSAGE),
        lambda: signer.sign_deterministic(MESSAGE),
        lambda: signer.sign_prehash(MESSAGE, PreHash.SHA2_256),
        lambda: signer.sign_prehash_deterministic(MESSAGE, PreHash.SHA2_256),
    ):
        with pytest.raises(fastslhdsa.ClosedError):
            call()
    with fastslhdsa.Signer(secret_key, threads=1, cache_layers=0) as scoped:
        scoped.sign(MESSAGE)
    assert scoped.closed
    with pytest.raises(TypeError):
        pickle.dumps(scoped)


def test_signer_arguments(pair):
    _public_key, secret_key = pair
    with pytest.raises(fastslhdsa.InvalidArgumentError) as error:
        fastslhdsa.Signer(secret_key, threads=17)
    assert error.value.status == -15
    for bad in ({"threads": -1}, {"cache_layers": 3}, {"cache_layers": -1}, {"threads": 2**32}):
        with pytest.raises(fastslhdsa.InvalidArgumentError):
            fastslhdsa.Signer(secret_key, **bad)
    for bad in ({"threads": True}, {"threads": 1.0}, {"cache_layers": "2"}):
        with pytest.raises(TypeError):
            fastslhdsa.Signer(secret_key, **bad)


def test_concurrent_use_of_one_signer(pair):
    public_key, secret_key = pair
    results, errors = [], []
    with fastslhdsa.Signer(secret_key, threads=2, cache_layers=1) as signer:

        def work(index):
            try:
                for round_index in range(3):
                    message = MESSAGE + bytes([index, round_index])
                    results.append((message, signer.sign(message)))
            except BaseException as error:  # pragma: no cover - reported below
                errors.append(error)

        workers = [threading.Thread(target=work, args=(index,)) for index in range(6)]
        for worker in workers:
            worker.start()
        for worker in workers:
            worker.join()
    assert not errors
    assert len(results) == 18
    assert all(fastslhdsa.verify(public_key, message, signature) for message, signature in results)


def test_close_while_other_threads_sign(pair):
    _public_key, secret_key = pair
    signer = fastslhdsa.Signer(secret_key, threads=2, cache_layers=0)
    outcomes = []
    start = threading.Event()

    def work():
        start.wait()
        for _ in range(5):
            try:
                signer.sign(MESSAGE)
                outcomes.append("signed")
            except fastslhdsa.ClosedError:
                outcomes.append("closed")

    workers = [threading.Thread(target=work) for _ in range(3)]
    for worker in workers:
        worker.start()
    start.set()
    signer.close()
    for worker in workers:
        worker.join()
    assert len(outcomes) == 15 and set(outcomes) <= {"signed", "closed"}
    assert signer.closed


def test_concurrent_free_functions(pair):
    public_key, secret_key = pair
    signatures = []
    workers = [
        threading.Thread(target=lambda: signatures.append(fastslhdsa.sign(secret_key, MESSAGE))) for _ in range(4)
    ]
    for worker in workers:
        worker.start()
    for worker in workers:
        worker.join()
    assert len(set(signatures)) == 4 and all(fastslhdsa.verify(public_key, MESSAGE, s) for s in signatures)


@pytest.mark.skipif(not hasattr(os, "fork"), reason="os.fork is POSIX only")
def test_signer_in_forked_child_raises(pair):
    _public_key, secret_key = pair
    with fastslhdsa.Signer(secret_key, threads=2, cache_layers=0) as signer:
        read_end, write_end = os.pipe()
        child = os.fork()
        if child == 0:  # pragma: no cover - runs in the child
            code = 1
            try:
                signer.sign(MESSAGE)
            except fastslhdsa.ClosedError:
                signer.close()
                code = 0 if signer.closed else 2
            os.write(write_end, bytes([code]))
            os._exit(0)
        os.close(write_end)
        code = os.read(read_end, 1)
        os.close(read_end)
        os.waitpid(child, 0)
        assert code == b"\0"
        assert fastslhdsa.verify(signer.public_key, MESSAGE, signer.sign(MESSAGE))


def test_errors_carry_status_strings():
    with pytest.raises(fastslhdsa.FastSlhDsaError) as error:
        fastslhdsa.keygen_from_seed(b"short")
    assert error.value.status == -3
    assert error.value.status_string in str(error.value)


def test_abi_mismatch_is_refused(monkeypatch):
    from fastslhdsa import _native

    monkeypatch.setattr(_native, "ABI_VERSION", _native.ABI_VERSION + 1)
    with pytest.raises(fastslhdsa.AbiMismatchError, match="ABI version"):
        _native.load(_native.library_path())


def test_wrong_platform_is_refused(monkeypatch):
    from fastslhdsa import _native

    monkeypatch.delenv(_native.LIBRARY_ENVIRONMENT_VARIABLE, raising=False)
    other = "aarch64-windows-gnu" if _native.detect_target() != "aarch64-windows-gnu" else "x86_64-linux-gnu"
    monkeypatch.setattr(_native, "detect_target", lambda: other)
    with pytest.raises(fastslhdsa.UnsupportedPlatformError, match="built for"):
        _native._bundled_library_path()


def test_cpu_variant_reported():
    assert fastslhdsa.cpu_variant() in ("avx512_sha", "avx512", "sha_ni", "avx2", "sha3", "sha2", "portable", "target")
    assert sys.version_info >= (3, 9)
