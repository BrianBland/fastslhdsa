"""Loading of the bundled fastslhdsa shared library through ctypes.

Each wheel carries exactly one shared library under fastslhdsa/_lib/ and names
the target it was built for in fastslhdsa/_lib/TARGET. At import the running
interpreter's platform is detected exactly and must equal that target; there
is no fallback to another library. FASTSLHDSA_LIBRARY may name a library file
explicitly (development against a local build); it gets the same ABI check.
"""

from __future__ import annotations

import ctypes
import os
from pathlib import Path

from ._errors import AbiMismatchError, LibraryLoadError, UnsupportedPlatformError
from ._platform import PlatformError, detect_target, library_file_name

# FASTSLHDSA_ABI_VERSION of include/fastslhdsa.h this binding is written for.
ABI_VERSION = 1

LIBRARY_ENVIRONMENT_VARIABLE = "FASTSLHDSA_LIBRARY"
_LIBRARY_DIRECTORY = Path(__file__).resolve().parent / "_lib"
_TARGET_FILE = _LIBRARY_DIRECTORY / "TARGET"


def _bundled_library_path() -> Path:
    if not _TARGET_FILE.is_file():
        raise LibraryLoadError(
            "this fastslhdsa installation carries no native library (fastslhdsa/_lib/TARGET is missing); "
            "reinstall it with pip so the build compiles the library, "
            f"or set {LIBRARY_ENVIRONMENT_VARIABLE} to a library file"
        )
    bundled_target = _TARGET_FILE.read_text(encoding="ascii").strip()
    try:
        running_target = detect_target()
    except PlatformError as error:
        raise UnsupportedPlatformError(str(error)) from None
    if bundled_target != running_target:
        raise UnsupportedPlatformError(
            f"this fastslhdsa installation was built for {bundled_target} but this interpreter runs on "
            f"{running_target}; reinstall fastslhdsa for {running_target}"
        )
    path = _LIBRARY_DIRECTORY / library_file_name(bundled_target)
    if not path.is_file():
        raise LibraryLoadError(f"fastslhdsa native library missing: {path}")
    return path


def library_path() -> Path:
    explicit = os.environ.get(LIBRARY_ENVIRONMENT_VARIABLE)
    if explicit:
        path = Path(explicit)
        if not path.is_file():
            raise LibraryLoadError(f"{LIBRARY_ENVIRONMENT_VARIABLE}={explicit!r} is not a file")
        return path
    return _bundled_library_path()


_i32 = ctypes.c_int32
_u32 = ctypes.c_uint32
_size = ctypes.c_size_t
_ptr = ctypes.c_void_p
_size_ptr = ctypes.POINTER(ctypes.c_size_t)
_text = ctypes.c_char_p

# message, context, signature output, capacity, length output.
_SIGN_TAIL = [_ptr, _size, _ptr, _size, _ptr, _size, _size_ptr]
# name: (restype, argtypes), exactly as declared in include/fastslhdsa.h.
FUNCTIONS = {
    "fastslhdsa_abi_version": (_i32, []),
    "fastslhdsa_check_abi": (_i32, [_i32]),
    "fastslhdsa_version": (_text, []),
    "fastslhdsa_status_string": (_text, [_i32]),
    "fastslhdsa_cpu_variant": (_text, []),
    "fastslhdsa_param_name": (_text, [_i32]),
    "fastslhdsa_public_key_bytes": (_size, [_i32]),
    "fastslhdsa_secret_key_bytes": (_size, [_i32]),
    "fastslhdsa_signature_bytes": (_size, [_i32]),
    "fastslhdsa_seed_bytes": (_size, [_i32]),
    "fastslhdsa_zeroize": (None, [_ptr, _size]),
    "fastslhdsa_keygen": (_i32, [_i32, _ptr, _size, _ptr, _size]),
    "fastslhdsa_keygen_from_seed": (_i32, [_i32, _ptr, _size, _ptr, _size, _ptr, _size]),
    "fastslhdsa_public_key_from_secret_key": (_i32, [_i32, _ptr, _size, _ptr, _size]),
    "fastslhdsa_sign": (_i32, [_i32, _ptr, _size] + _SIGN_TAIL),
    "fastslhdsa_sign_deterministic": (_i32, [_i32, _ptr, _size] + _SIGN_TAIL),
    "fastslhdsa_sign_prehash": (_i32, [_i32, _i32, _ptr, _size] + _SIGN_TAIL),
    "fastslhdsa_sign_prehash_deterministic": (_i32, [_i32, _i32, _ptr, _size] + _SIGN_TAIL),
    "fastslhdsa_verify": (_i32, [_i32, _ptr, _size, _ptr, _size, _ptr, _size, _ptr, _size]),
    "fastslhdsa_verify_prehash": (_i32, [_i32, _i32, _ptr, _size, _ptr, _size, _ptr, _size, _ptr, _size]),
    "fastslhdsa_signer_size": (_size, [_i32, _i32]),
    "fastslhdsa_signer_init": (_i32, [_ptr, _size, _i32, _ptr, _size, _u32, _i32]),
    "fastslhdsa_signer_sign": (_i32, [_ptr] + _SIGN_TAIL),
    "fastslhdsa_signer_sign_deterministic": (_i32, [_ptr] + _SIGN_TAIL),
    "fastslhdsa_signer_sign_prehash": (_i32, [_ptr, _i32] + _SIGN_TAIL),
    "fastslhdsa_signer_sign_prehash_deterministic": (_i32, [_ptr, _i32] + _SIGN_TAIL),
    "fastslhdsa_signer_public_key": (_i32, [_ptr, _ptr, _size]),
    "fastslhdsa_signer_destroy": (_i32, [_ptr]),
}


def load(path: Path) -> ctypes.CDLL:
    """Loads one fastslhdsa library file, declares every function and checks its ABI version."""
    try:
        library = ctypes.CDLL(str(path))
    except OSError as error:
        raise LibraryLoadError(f"could not load the fastslhdsa native library {path}: {error}") from error
    for name, (restype, argtypes) in FUNCTIONS.items():
        try:
            function = getattr(library, name)
        except AttributeError as error:
            raise LibraryLoadError(f"{path} does not export {name}; it is not a fastslhdsa library") from error
        function.restype = restype
        function.argtypes = argtypes
    if library.fastslhdsa_check_abi(ABI_VERSION) != 0:
        raise AbiMismatchError(
            f"the fastslhdsa native library {path} has ABI version {library.fastslhdsa_abi_version()} "
            f"(library {library.fastslhdsa_version().decode()}) but this Python package needs ABI "
            f"version {ABI_VERSION}; reinstall fastslhdsa so the package and its library match"
        )
    return library


lib = load(library_path())
