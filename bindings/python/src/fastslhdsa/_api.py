"""The fastslhdsa Python API over the C ABI (docs/ABI.md)."""

from __future__ import annotations

import ctypes
import enum
import hmac
import os
import threading
from typing import Any, NamedTuple, NoReturn, Optional, Tuple, Union

from ._errors import (
    STATUS_INVALID_SIGNATURE,
    STATUS_OK,
    ClosedError,
    InvalidArgumentError,
    InvalidLengthError,
    error_class,
)
from ._native import lib

BytesLike = Union[bytes, bytearray, memoryview]

CONTEXT_BYTES_MAX = 255
CACHE_LAYERS_MAX = 2
THREADS_MAX = 16
_UINT32_MAX = 0xFFFFFFFF


def _status_string(status: int) -> str:
    return lib.fastslhdsa_status_string(status).decode("ascii", "replace")


def _raise(status: int, operation: str) -> NoReturn:
    assert status != STATUS_OK
    message = _status_string(status)
    raise error_class(status)(f"{operation}: {message}", status, message)


def _check(status: int, operation: str) -> None:
    if status != STATUS_OK:
        _raise(status, operation)


class ParameterSet(enum.Enum):
    """The twelve FIPS 205 parameter sets. SHA2_128S is the default."""

    SHA2_128S = 1
    SHA2_128F = 2
    SHA2_192S = 3
    SHA2_192F = 4
    SHA2_256S = 5
    SHA2_256F = 6
    SHAKE_128S = 7
    SHAKE_128F = 8
    SHAKE_192S = 9
    SHAKE_192F = 10
    SHAKE_256S = 11
    SHAKE_256F = 12

    @property
    def fips_name(self) -> str:
        """The FIPS 205 name, such as "SLH-DSA-SHA2-128s"."""
        return _SIZES[self][0]

    @property
    def public_key_bytes(self) -> int:
        return _SIZES[self][1]

    @property
    def secret_key_bytes(self) -> int:
        return _SIZES[self][2]

    @property
    def signature_bytes(self) -> int:
        return _SIZES[self][3]

    @property
    def seed_bytes(self) -> int:
        return _SIZES[self][4]

    @classmethod
    def from_name(cls, name: str) -> "ParameterSet":
        """The set named exactly name ("SLH-DSA-SHA2-128s"), or InvalidArgumentError."""
        if not isinstance(name, str):
            raise TypeError(f"name must be str, not {type(name).__name__}")
        for member in cls:
            if member.fips_name == name:
                return member
        raise InvalidArgumentError(f"unknown parameter set name {name!r}")


DEFAULT_PARAMETER_SET = ParameterSet.SHA2_128S


def _read_sizes() -> dict:
    sizes = {}
    for member in ParameterSet:
        value = member.value
        name = lib.fastslhdsa_param_name(value)
        assert name is not None, member
        sizes[member] = (
            name.decode("ascii"),
            lib.fastslhdsa_public_key_bytes(value),
            lib.fastslhdsa_secret_key_bytes(value),
            lib.fastslhdsa_signature_bytes(value),
            lib.fastslhdsa_seed_bytes(value),
        )
        assert sizes[member][2] == 2 * sizes[member][1]
    return sizes


_SIZES = _read_sizes()


class PreHash(enum.Enum):
    """Pre-hash functions of HashSLH-DSA (FIPS 205 section 10.2)."""

    SHA2_256 = 1
    SHA2_384 = 2
    SHA2_512 = 3
    SHA2_224 = 4
    SHA2_512_224 = 5
    SHA2_512_256 = 6
    SHA3_224 = 7
    SHA3_256 = 8
    SHA3_384 = 9
    SHA3_512 = 10
    SHAKE_128 = 11
    SHAKE_256 = 12


def _require_parameter_set(value: Any) -> ParameterSet:
    if not isinstance(value, ParameterSet):
        raise TypeError(f"parameter_set must be a fastslhdsa.ParameterSet, not {type(value).__name__}")
    return value


def _require_prehash(value: Any) -> PreHash:
    if not isinstance(value, PreHash):
        raise TypeError(f"prehash must be a fastslhdsa.PreHash, not {type(value).__name__}")
    return value


def _input(data: Any, what: str) -> Tuple[Any, int]:
    """A pointer argument and length for a bytes-like input.

    bytes are passed as they are and writable contiguous buffers are pinned
    (exported) for the call, both without a copy. Read-only buffers other
    than bytes, and non-contiguous ones, are copied once.
    """
    if isinstance(data, bytes):
        return (data if data else None), len(data)
    if isinstance(data, (str, SecretKey, PublicKey)) or isinstance(data, (int, float)):
        raise TypeError(f"{what} must be bytes-like (bytes, bytearray, memoryview), not {type(data).__name__}")
    try:
        view = memoryview(data)
    except TypeError:
        raise TypeError(
            f"{what} must be bytes-like (bytes, bytearray, memoryview), not {type(data).__name__}"
        ) from None
    if view.nbytes == 0:
        return None, 0
    if view.readonly or not view.c_contiguous:
        copy = view.tobytes()
        return copy, len(copy)
    flat = view.cast("B")
    return (ctypes.c_char * flat.nbytes).from_buffer(flat), flat.nbytes


def _context(context: Any) -> Tuple[Any, int]:
    return _input(context, "context")


class PublicKey:
    """An SLH-DSA public key (PK.seed || PK.root) of one parameter set."""

    __slots__ = ("_parameter_set", "_bytes")

    def __init__(self, parameter_set: ParameterSet, data: BytesLike) -> None:
        _require_parameter_set(parameter_set)
        raw = bytes(memoryview(_reject_key_object(data, "public key")))
        if len(raw) != parameter_set.public_key_bytes:
            raise InvalidLengthError(
                f"a {parameter_set.fips_name} public key has {parameter_set.public_key_bytes} bytes, not {len(raw)}",
                -3,
                _status_string(-3),
            )
        self._parameter_set = parameter_set
        self._bytes = raw

    @classmethod
    def from_bytes(cls, parameter_set: ParameterSet, data: BytesLike) -> "PublicKey":
        return cls(parameter_set, data)

    @property
    def parameter_set(self) -> ParameterSet:
        return self._parameter_set

    def to_bytes(self) -> bytes:
        return self._bytes

    def __bytes__(self) -> bytes:
        return self._bytes

    def __len__(self) -> int:
        return len(self._bytes)

    def __eq__(self, other: object) -> bool:
        if not isinstance(other, PublicKey):
            return NotImplemented
        return self._parameter_set is other._parameter_set and hmac.compare_digest(self._bytes, other._bytes)

    def __hash__(self) -> int:
        return hash((self._parameter_set, self._bytes))

    def __repr__(self) -> str:
        return f"PublicKey({self._parameter_set.fips_name}, {self._bytes.hex()})"

    def __reduce__(self) -> Any:
        return (PublicKey, (self._parameter_set, self._bytes))

    def verify(self, message: BytesLike, signature: Union["Signature", BytesLike], *, context: BytesLike = b"") -> bool:
        """Same as fastslhdsa.verify(self, ...)."""
        return verify(self, message, signature, context=context)

    def verify_prehash(
        self, message: BytesLike, signature: Union["Signature", BytesLike], prehash: PreHash, *, context: BytesLike = b""
    ) -> bool:
        """Same as fastslhdsa.verify_prehash(self, ...)."""
        return verify_prehash(self, message, signature, prehash, context=context)


def _reject_key_object(data: Any, what: str) -> Any:
    if isinstance(data, (SecretKey, PublicKey, str)):
        raise TypeError(f"{what} bytes must be bytes-like, not {type(data).__name__}")
    return data


class Signature(bytes):
    """A signature: plain bytes with its own type."""

    def __repr__(self) -> str:
        return f"Signature({len(self)} bytes, {bytes(self[:8]).hex()}...)"


class SecretKey:
    """An SLH-DSA secret key (SK.seed || SK.prf || PK.seed || PK.root).

    The bytes live in native memory and are zeroized by close(), by leaving
    a with block, and when the object is collected. repr() never shows them,
    and pickling or copying is refused. export_bytes() is the one way out.
    """

    __slots__ = ("_parameter_set", "_buffer", "_public_key", "__weakref__")

    def __init__(self, parameter_set: ParameterSet, data: BytesLike) -> None:
        """Validates the length and the key's PK.root through the library."""
        _require_parameter_set(parameter_set)
        pointer, length = _input(_reject_key_object(data, "secret key"), "secret key")
        public = ctypes.create_string_buffer(parameter_set.public_key_bytes)
        status = lib.fastslhdsa_public_key_from_secret_key(
            parameter_set.value, pointer, length, public, parameter_set.public_key_bytes
        )
        _check(status, "SecretKey")
        buffer = ctypes.create_string_buffer(length)
        ctypes.memmove(buffer, pointer, length)
        self._parameter_set = parameter_set
        self._buffer: Optional[ctypes.Array] = buffer
        self._public_key = PublicKey(parameter_set, public.raw)

    @classmethod
    def from_bytes(cls, parameter_set: ParameterSet, data: BytesLike) -> "SecretKey":
        return cls(parameter_set, data)

    @classmethod
    def _adopt(cls, parameter_set: ParameterSet, buffer: ctypes.Array, public_key: PublicKey) -> "SecretKey":
        assert len(buffer) == parameter_set.secret_key_bytes
        key = cls.__new__(cls)
        key._parameter_set = parameter_set
        key._buffer = buffer
        key._public_key = public_key
        return key

    @property
    def parameter_set(self) -> ParameterSet:
        return self._parameter_set

    @property
    def public_key(self) -> PublicKey:
        return self._public_key

    @property
    def closed(self) -> bool:
        return self._buffer is None

    def _native(self) -> ctypes.Array:
        if self._buffer is None:
            raise ClosedError("the secret key was closed (zeroized)", -13, _status_string(-13))
        return self._buffer

    def export_bytes(self) -> bytes:
        """The secret key bytes. Treat the result as secret; Python cannot wipe bytes objects."""
        return self._native().raw

    def zeroize(self) -> None:
        """Overwrites the key with zeros; afterwards every use raises ClosedError. Idempotent."""
        buffer = self._buffer
        if buffer is None:
            return
        self._buffer = None
        lib.fastslhdsa_zeroize(buffer, len(buffer))

    close = zeroize

    def __enter__(self) -> "SecretKey":
        return self

    def __exit__(self, *exc_info: object) -> None:
        self.zeroize()

    def __del__(self) -> None:
        try:
            self.zeroize()
        except Exception:
            pass

    def __repr__(self) -> str:
        state = "closed" if self._buffer is None else "<redacted>"
        return f"SecretKey({self._parameter_set.fips_name}, {state})"

    __str__ = __repr__

    def __eq__(self, other: object) -> bool:
        if not isinstance(other, SecretKey):
            return NotImplemented
        return self._parameter_set is other._parameter_set and hmac.compare_digest(
            self._native().raw, other._native().raw
        )

    __hash__ = None  # type: ignore[assignment]

    def __reduce__(self) -> NoReturn:
        raise TypeError("SecretKey cannot be pickled or copied; use export_bytes() explicitly")

    def __copy__(self) -> NoReturn:
        raise TypeError("SecretKey cannot be copied; use export_bytes() explicitly")

    def __deepcopy__(self, memo: object) -> NoReturn:
        raise TypeError("SecretKey cannot be copied; use export_bytes() explicitly")


class KeyPair(NamedTuple):
    public_key: PublicKey
    secret_key: SecretKey


def keygen(parameter_set: ParameterSet = DEFAULT_PARAMETER_SET) -> KeyPair:
    """A fresh key pair from operating system randomness."""
    _require_parameter_set(parameter_set)
    public = ctypes.create_string_buffer(parameter_set.public_key_bytes)
    secret = ctypes.create_string_buffer(parameter_set.secret_key_bytes)
    status = lib.fastslhdsa_keygen(parameter_set.value, public, len(public), secret, len(secret))
    _check(status, "keygen")
    public_key = PublicKey(parameter_set, public.raw)
    return KeyPair(public_key, SecretKey._adopt(parameter_set, secret, public_key))


def keygen_from_seed(seed: BytesLike, parameter_set: ParameterSet = DEFAULT_PARAMETER_SET) -> KeyPair:
    """The key pair of seed = SK.seed || SK.prf || PK.seed (3n bytes), deterministic."""
    _require_parameter_set(parameter_set)
    pointer, length = _input(seed, "seed")
    public = ctypes.create_string_buffer(parameter_set.public_key_bytes)
    secret = ctypes.create_string_buffer(parameter_set.secret_key_bytes)
    status = lib.fastslhdsa_keygen_from_seed(
        parameter_set.value, pointer, length, public, len(public), secret, len(secret)
    )
    _check(status, "keygen_from_seed")
    public_key = PublicKey(parameter_set, public.raw)
    return KeyPair(public_key, SecretKey._adopt(parameter_set, secret, public_key))


def _require_secret_key(value: Any) -> SecretKey:
    if not isinstance(value, SecretKey):
        raise TypeError(f"secret_key must be a fastslhdsa.SecretKey, not {type(value).__name__}")
    return value


def _require_public_key(value: Any) -> PublicKey:
    if not isinstance(value, PublicKey):
        raise TypeError(f"public_key must be a fastslhdsa.PublicKey, not {type(value).__name__}")
    return value


def _signature_input(signature: Any) -> Tuple[Any, int]:
    return _input(signature, "signature")


def _sign_call(function: Any, leading: tuple, parameter_set: ParameterSet, message: Any, context: Any, name: str) -> Signature:
    message_pointer, message_length = _input(message, "message")
    context_pointer, context_length = _context(context)
    capacity = parameter_set.signature_bytes
    output = ctypes.create_string_buffer(capacity)
    length = ctypes.c_size_t(0)
    status = function(
        *leading, message_pointer, message_length, context_pointer, context_length, output, capacity, ctypes.byref(length)
    )
    _check(status, name)
    assert length.value == capacity
    return Signature(ctypes.string_at(output, length.value))


def sign(secret_key: SecretKey, message: BytesLike, *, context: BytesLike = b"") -> Signature:
    """Hedged SLH-DSA signature (fresh randomness per signature, the FIPS 205 default)."""
    key = _require_secret_key(secret_key)
    native = key._native()
    leading = (key.parameter_set.value, native, len(native))
    return _sign_call(lib.fastslhdsa_sign, leading, key.parameter_set, message, context, "sign")


def sign_deterministic(secret_key: SecretKey, message: BytesLike, *, context: BytesLike = b"") -> Signature:
    """Deterministic SLH-DSA signature: same key, message and context give the same bytes."""
    key = _require_secret_key(secret_key)
    native = key._native()
    leading = (key.parameter_set.value, native, len(native))
    return _sign_call(lib.fastslhdsa_sign_deterministic, leading, key.parameter_set, message, context, "sign_deterministic")


def sign_prehash(secret_key: SecretKey, message: BytesLike, prehash: PreHash, *, context: BytesLike = b"") -> Signature:
    """Hedged HashSLH-DSA signature; message is the message, the library hashes it with prehash."""
    key = _require_secret_key(secret_key)
    function = _require_prehash(prehash)
    native = key._native()
    leading = (key.parameter_set.value, function.value, native, len(native))
    return _sign_call(lib.fastslhdsa_sign_prehash, leading, key.parameter_set, message, context, "sign_prehash")


def sign_prehash_deterministic(
    secret_key: SecretKey, message: BytesLike, prehash: PreHash, *, context: BytesLike = b""
) -> Signature:
    """Deterministic HashSLH-DSA signature."""
    key = _require_secret_key(secret_key)
    function = _require_prehash(prehash)
    native = key._native()
    leading = (key.parameter_set.value, function.value, native, len(native))
    return _sign_call(
        lib.fastslhdsa_sign_prehash_deterministic, leading, key.parameter_set, message, context, "sign_prehash_deterministic"
    )


def _verify_result(status: int, name: str) -> bool:
    if status == STATUS_OK:
        return True
    if status == STATUS_INVALID_SIGNATURE:
        return False
    _raise(status, name)


def verify(
    public_key: PublicKey, message: BytesLike, signature: Union[Signature, BytesLike], *, context: BytesLike = b""
) -> bool:
    """True for a valid signature, False for an invalid one (any length).
    Raises only for programmer errors such as a context over 255 bytes."""
    key = _require_public_key(public_key)
    message_pointer, message_length = _input(message, "message")
    context_pointer, context_length = _context(context)
    signature_pointer, signature_length = _signature_input(signature)
    status = lib.fastslhdsa_verify(
        key.parameter_set.value,
        key._bytes,
        len(key._bytes),
        message_pointer,
        message_length,
        context_pointer,
        context_length,
        signature_pointer,
        signature_length,
    )
    return _verify_result(status, "verify")


def verify_prehash(
    public_key: PublicKey,
    message: BytesLike,
    signature: Union[Signature, BytesLike],
    prehash: PreHash,
    *,
    context: BytesLike = b"",
) -> bool:
    """HashSLH-DSA verification; message is the message, as for sign_prehash."""
    key = _require_public_key(public_key)
    function = _require_prehash(prehash)
    message_pointer, message_length = _input(message, "message")
    context_pointer, context_length = _context(context)
    signature_pointer, signature_length = _signature_input(signature)
    status = lib.fastslhdsa_verify_prehash(
        key.parameter_set.value,
        function.value,
        key._bytes,
        len(key._bytes),
        message_pointer,
        message_length,
        context_pointer,
        context_length,
        signature_pointer,
        signature_length,
    )
    return _verify_result(status, "verify_prehash")


def _require_count(value: Any, name: str, maximum: int) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise TypeError(f"{name} must be int, not {type(value).__name__}")
    if value < 0 or value > maximum:
        raise InvalidArgumentError(f"{name} must be in 0..{maximum}, not {value}")
    return value


class Signer:
    """Repeated signing with one key: the fastest path.

    Holds a validated copy of the key, worker threads and a verified cache of
    the top hypertree layers in native memory. threads=0 runs
    min(logical CPUs, 8) threads, 1 runs none. cache_layers 0..2 (2 is the
    fastest; it costs about 0.5-1.3 MiB for the s sets).

    Thread safety: any thread may call a Signer; calls on one Signer are
    serialised with a lock (concurrent callers wait their turn). close() is
    idempotent, waits for a running call, joins the threads and zeroizes the
    memory; afterwards every call raises ClosedError. A Signer inherited by a
    forked child process raises ClosedError there.
    """

    def __init__(self, secret_key: SecretKey, *, threads: int = 0, cache_layers: int = CACHE_LAYERS_MAX) -> None:
        key = _require_secret_key(secret_key)
        thread_count = _require_count(threads, "threads", _UINT32_MAX)
        layers = _require_count(cache_layers, "cache_layers", CACHE_LAYERS_MAX)
        parameter_set = key.parameter_set
        size = lib.fastslhdsa_signer_size(parameter_set.value, layers)
        assert size > 0
        memory = ctypes.create_string_buffer(size)
        native = key._native()
        status = lib.fastslhdsa_signer_init(memory, size, parameter_set.value, native, len(native), thread_count, layers)
        _check(status, "Signer")
        self._parameter_set = parameter_set
        self._memory: Optional[ctypes.Array] = memory
        self._lock = threading.Lock()
        self._process_id = os.getpid()
        public = ctypes.create_string_buffer(parameter_set.public_key_bytes)
        _check(lib.fastslhdsa_signer_public_key(memory, public, len(public)), "Signer.public_key")
        self._public_key = PublicKey(parameter_set, public.raw)

    @property
    def parameter_set(self) -> ParameterSet:
        return self._parameter_set

    @property
    def public_key(self) -> PublicKey:
        return self._public_key

    @property
    def closed(self) -> bool:
        return self._memory is None

    def _live_memory(self) -> ctypes.Array:
        memory = self._memory
        if memory is None:
            raise ClosedError("the signer was closed", -13, _status_string(-13))
        if self._process_id != os.getpid():
            raise ClosedError("a signer cannot be used in a forked child process", -13, _status_string(-13))
        return memory

    def _sign(self, function: Any, prehash: Optional[PreHash], message: Any, context: Any, name: str) -> Signature:
        with self._lock:
            memory = self._live_memory()
            leading = (memory,) if prehash is None else (memory, prehash.value)
            return _sign_call(function, leading, self._parameter_set, message, context, name)

    def sign(self, message: BytesLike, *, context: BytesLike = b"") -> Signature:
        """Hedged signature (the default)."""
        return self._sign(lib.fastslhdsa_signer_sign, None, message, context, "Signer.sign")

    def sign_deterministic(self, message: BytesLike, *, context: BytesLike = b"") -> Signature:
        """Deterministic signature."""
        return self._sign(lib.fastslhdsa_signer_sign_deterministic, None, message, context, "Signer.sign_deterministic")

    def sign_prehash(self, message: BytesLike, prehash: PreHash, *, context: BytesLike = b"") -> Signature:
        """Hedged HashSLH-DSA signature of message hashed with prehash."""
        function = _require_prehash(prehash)
        return self._sign(lib.fastslhdsa_signer_sign_prehash, function, message, context, "Signer.sign_prehash")

    def sign_prehash_deterministic(self, message: BytesLike, prehash: PreHash, *, context: BytesLike = b"") -> Signature:
        """Deterministic HashSLH-DSA signature."""
        function = _require_prehash(prehash)
        return self._sign(
            lib.fastslhdsa_signer_sign_prehash_deterministic, function, message, context, "Signer.sign_prehash_deterministic"
        )

    def close(self) -> None:
        """Joins the threads and zeroizes the signer memory. Idempotent."""
        with self._lock:
            memory = self._memory
            if memory is None:
                return
            if self._process_id != os.getpid():
                # The child has no worker threads to join: wipe its copy only.
                self._memory = None
                lib.fastslhdsa_zeroize(memory, len(memory))
                return
            _check(lib.fastslhdsa_signer_destroy(memory), "Signer.close")
            self._memory = None

    def __enter__(self) -> "Signer":
        return self

    def __exit__(self, *exc_info: object) -> None:
        self.close()

    def __del__(self) -> None:
        try:
            self.close()
        except Exception:
            pass

    def __repr__(self) -> str:
        state = "closed" if self._memory is None else "open"
        return f"Signer({self._parameter_set.fips_name}, {state})"

    def __reduce__(self) -> NoReturn:
        raise TypeError("Signer cannot be pickled or copied")


def library_version() -> str:
    """Version of the loaded native library."""
    return lib.fastslhdsa_version().decode("ascii")


def cpu_variant() -> str:
    """SHA-256 code path the native library picked for this CPU."""
    return lib.fastslhdsa_cpu_variant().decode("ascii")
