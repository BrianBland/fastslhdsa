"""Typed errors. Every non-OK library status maps to exactly one class."""

from __future__ import annotations

from typing import Optional

# FASTSLHDSA_ERR_* of include/fastslhdsa.h.
STATUS_OK = 0
STATUS_INVALID_SIGNATURE = -1
STATUS_BAD_PARAM = -2
STATUS_BAD_LENGTH = -3
STATUS_NULL_POINTER = -4
STATUS_CONTEXT_TOO_LONG = -5
STATUS_KEY_INCONSISTENT = -6
STATUS_FAULT_DETECTED = -7
STATUS_CACHE_MISMATCH = -8
STATUS_RANDOM_UNAVAILABLE = -9
STATUS_BUFFER_TOO_SMALL = -10
STATUS_BUSY = -11
STATUS_ABI_MISMATCH = -12
STATUS_BAD_HANDLE = -13
STATUS_OVERLAP = -14
STATUS_BAD_THREAD_COUNT = -15
STATUS_THREAD_START_FAILED = -16


class FastSlhDsaError(Exception):
    """Base of every fastslhdsa error. `status` is the library status code
    (or None for errors raised before any library call) and `status_string`
    the library's message for it."""

    def __init__(self, message: str, status: Optional[int] = None, status_string: Optional[str] = None) -> None:
        super().__init__(message)
        self.status = status
        self.status_string = status_string


class LibraryLoadError(FastSlhDsaError, ImportError):
    """The bundled native library is missing or cannot be loaded."""


class UnsupportedPlatformError(LibraryLoadError):
    """No native library exists for this platform, or the wheel is for another one."""


class AbiMismatchError(LibraryLoadError):
    """The native library's ABI version differs from the one this package needs."""


class InvalidArgumentError(FastSlhDsaError, ValueError):
    """A programmer error: wrong length, unknown value, bad thread count."""


class InvalidLengthError(InvalidArgumentError):
    """A key, seed or buffer has the wrong length for its parameter set."""


class ContextTooLongError(InvalidArgumentError):
    """The context string is longer than 255 bytes."""


class InvalidKeyError(InvalidArgumentError):
    """The secret key does not match its own PK.root."""


class FaultDetectedError(FastSlhDsaError):
    """A signing self-check failed; no signature was released. Retrying is
    allowed; repeated failures mean broken hardware or memory corruption."""


class RandomUnavailableError(FastSlhDsaError):
    """The operating system's random source failed."""


class SignerBusyError(FastSlhDsaError):
    """Another call is using this signer (the Python wrapper serialises its
    own calls, so this only appears if the library reports it)."""


class ClosedError(FastSlhDsaError):
    """The signer or secret key was closed (or used in a forked child)."""


class ThreadStartError(FastSlhDsaError):
    """The operating system refused to start the signer's worker threads."""


_CLASS_BY_STATUS = {
    STATUS_BAD_PARAM: InvalidArgumentError,
    STATUS_BAD_LENGTH: InvalidLengthError,
    STATUS_NULL_POINTER: InvalidArgumentError,
    STATUS_CONTEXT_TOO_LONG: ContextTooLongError,
    STATUS_KEY_INCONSISTENT: InvalidKeyError,
    STATUS_FAULT_DETECTED: FaultDetectedError,
    STATUS_CACHE_MISMATCH: FaultDetectedError,
    STATUS_RANDOM_UNAVAILABLE: RandomUnavailableError,
    STATUS_BUFFER_TOO_SMALL: InvalidArgumentError,
    STATUS_BUSY: SignerBusyError,
    STATUS_ABI_MISMATCH: AbiMismatchError,
    STATUS_BAD_HANDLE: ClosedError,
    STATUS_OVERLAP: InvalidArgumentError,
    STATUS_BAD_THREAD_COUNT: InvalidArgumentError,
    STATUS_THREAD_START_FAILED: ThreadStartError,
}


def error_class(status: int) -> type:
    assert status != STATUS_OK
    return _CLASS_BY_STATUS.get(status, InvalidArgumentError)
