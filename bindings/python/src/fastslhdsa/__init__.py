"""fastslhdsa: fast SLH-DSA (FIPS 205) signatures.

    import fastslhdsa
    public_key, secret_key = fastslhdsa.keygen()
    signature = fastslhdsa.sign(secret_key, b"message")
    assert fastslhdsa.verify(public_key, b"message", signature)
"""

from ._api import (
    CONTEXT_BYTES_MAX,
    DEFAULT_PARAMETER_SET,
    BytesLike,
    KeyPair,
    ParameterSet,
    PreHash,
    PublicKey,
    SecretKey,
    Signature,
    Signer,
    cpu_variant,
    keygen,
    keygen_from_seed,
    library_version,
    sign,
    sign_deterministic,
    sign_prehash,
    sign_prehash_deterministic,
    verify,
    verify_prehash,
)
from ._errors import (
    AbiMismatchError,
    ClosedError,
    ContextTooLongError,
    FastSlhDsaError,
    FaultDetectedError,
    InvalidArgumentError,
    InvalidKeyError,
    InvalidLengthError,
    LibraryLoadError,
    RandomUnavailableError,
    SignerBusyError,
    ThreadStartError,
    UnsupportedPlatformError,
)
from ._native import ABI_VERSION
from ._version import __version__

__all__ = [
    "ABI_VERSION",
    "CONTEXT_BYTES_MAX",
    "DEFAULT_PARAMETER_SET",
    "AbiMismatchError",
    "BytesLike",
    "ClosedError",
    "ContextTooLongError",
    "FastSlhDsaError",
    "FaultDetectedError",
    "InvalidArgumentError",
    "InvalidKeyError",
    "InvalidLengthError",
    "KeyPair",
    "LibraryLoadError",
    "ParameterSet",
    "PreHash",
    "PublicKey",
    "RandomUnavailableError",
    "SecretKey",
    "Signature",
    "Signer",
    "SignerBusyError",
    "ThreadStartError",
    "UnsupportedPlatformError",
    "__version__",
    "cpu_variant",
    "keygen",
    "keygen_from_seed",
    "library_version",
    "sign",
    "sign_deterministic",
    "sign_prehash",
    "sign_prehash_deterministic",
    "verify",
    "verify_prehash",
]
