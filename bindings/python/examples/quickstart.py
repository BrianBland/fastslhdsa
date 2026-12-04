"""Runnable example: python examples/quickstart.py"""

import fastslhdsa
from fastslhdsa import ParameterSet, PreHash

# One-shot: key pair, hedged signature, verification (SLH-DSA-SHA2-128s by default).
public_key, secret_key = fastslhdsa.keygen()
signature = fastslhdsa.sign(secret_key, b"hello", context=b"example")
assert fastslhdsa.verify(public_key, b"hello", signature, context=b"example")
assert not fastslhdsa.verify(public_key, b"tampered", signature, context=b"example")
print(f"{public_key.parameter_set.fips_name}: {len(signature)}-byte signature verified")

# Repeated signing with one key: a Signer keeps threads and a verified cache.
with secret_key, fastslhdsa.Signer(secret_key) as signer:
    for message in (b"first", b"second", b"third"):
        assert public_key.verify(message, signer.sign(message))
    digest_signature = signer.sign_prehash(b"a large document", PreHash.SHA2_256)
    assert fastslhdsa.verify_prehash(public_key, b"a large document", digest_signature, PreHash.SHA2_256)
print("signer: 4 signatures verified; key and signer zeroized on exit")

# Keys travel as bytes; importing a secret key validates it.
other_public, other_secret = fastslhdsa.keygen(ParameterSet.SHAKE_128F)
stored = other_secret.export_bytes()
restored = fastslhdsa.SecretKey.from_bytes(ParameterSet.SHAKE_128F, stored)
assert restored.public_key == other_public
print(repr(restored))
restored.zeroize()
other_secret.zeroize()
