"""PyCryptodome SLH-DSA-SHA2-128s: slhdsa.new(key) signs hedged (its default).

Prints every sample in the JSON format of c/harness.c. Run counts come from
KEYGEN_RUNS, SIGN_RUNS and VERIFY_RUNS.
"""
import json
import os
import time

from Crypto.PublicKey import SLHDSA
from Crypto.Signature import slhdsa

MESSAGE_BYTES = 32


def runs_from_env(name):
    runs = int(os.environ[name])
    assert runs > 0, name
    return runs


def time_runs(runs, operation):
    samples = []
    result = None
    for _ in range(runs):
        start = time.perf_counter_ns()
        result = operation()
        samples.append((time.perf_counter_ns() - start) / 1e6)
    return samples, result


def main():
    keygen_runs = runs_from_env("KEYGEN_RUNS")
    sign_runs = runs_from_env("SIGN_RUNS")
    verify_runs = runs_from_env("VERIFY_RUNS")
    message = bytes((index * 7 + 1) & 0xFF for index in range(MESSAGE_BYTES))

    def keygen():
        return SLHDSA.generate(param_set=SLHDSA.SLH_DSA_SHA2_128s)

    keygen()
    keygen_samples, _ = time_runs(keygen_runs, keygen)
    key = keygen()
    signer = slhdsa.new(key)
    signer.sign(message)
    sign_samples, signature = time_runs(sign_runs, lambda: signer.sign(message))
    assert len(signature) == 7856
    verifier = slhdsa.new(key.public_key())

    def verify(candidate):
        try:
            verifier.verify(message, candidate)
            return True
        except ValueError:
            return False

    verify_results = []
    verify_samples, _ = time_runs(verify_runs, lambda: verify_results.append(verify(signature)))
    verify_ok = all(verify_results)
    tampered = bytearray(signature)
    tampered[100] ^= 1
    tamper_rejected = not verify(bytes(tampered))
    print(json.dumps({"keygen_ms": keygen_samples, "sign_ms": sign_samples, "verify_ms": verify_samples,
                      "verify_ok": verify_ok, "tamper_rejected": tamper_rejected}))
    assert verify_ok and tamper_rejected


main()
