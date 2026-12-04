# fastslhdsa for Python

Python bindings for [fastslhdsa](https://github.com/gakonst/fastslhdsa), a fast,
zero-allocation SLH-DSA (FIPS 205) library. Pure Python over the library's C ABI
(ctypes), Python 3.9 or newer, typed (`py.typed`). Linux (glibc and musl),
macOS and Windows on x86_64 and arm64.

## Install

```sh
pip install 'fastslhdsa @ git+https://github.com/gakonst/fastslhdsa#subdirectory=bindings/python'
```

Nothing has to be preinstalled: the build compiles the native library from the
repository's Zig sources with Zig 0.17.1 from the `ziglang` package, which pip
fetches as a build dependency (about a minute of compiling). Pin a commit or
tag with `...fastslhdsa@<ref>#subdirectory=bindings/python`. In a
requirements file: `fastslhdsa @ git+https://github.com/gakonst/fastslhdsa@<ref>#subdirectory=bindings/python`.

Build variables: `FASTSLHDSA_ZIG=/path/to/zig` uses that Zig instead of the
`ziglang` package; `FASTSLHDSA_DIST=<dir>` packages a prebuilt
`zig build dist` tree instead of compiling. Nothing is ever downloaded at run
time.

## Quick start

```python
import fastslhdsa

public_key, secret_key = fastslhdsa.keygen()            # SLH-DSA-SHA2-128s
signature = fastslhdsa.sign(secret_key, b"message")    # hedged (randomized)
assert fastslhdsa.verify(public_key, b"message", signature)
assert not fastslhdsa.verify(public_key, b"other", signature)
```

## Signer: the fastest path for many signatures

```python
from fastslhdsa import ParameterSet, PreHash, Signer, keygen

public_key, secret_key = keygen(ParameterSet.SHA2_128S)
with secret_key, Signer(secret_key, threads=0, cache_layers=2) as signer:
    signature = signer.sign(b"message", context=b"my-app v1")
    same_bytes = signer.sign_deterministic(b"message")
    big = signer.sign_prehash(b"large document", PreHash.SHA2_256)
# leaving the block joined the threads and zeroized the key and the signer
```

`threads=0` uses min(logical CPUs, 8) threads, `1` none; `cache_layers=2`
(default) caches the top hypertree layers for the fastest signing. A Signer
may be used from any thread; its calls are serialised with a lock.

## API

- `ParameterSet`: the 12 FIPS 205 sets (`SHA2_128S` default ... `SHAKE_256F`),
  with `fips_name`, `public_key_bytes`, `secret_key_bytes`, `signature_bytes`,
  `seed_bytes`, `from_name()`. `PreHash`: the 12 HashSLH-DSA functions.
- `keygen(parameter_set=SHA2_128S)`, `keygen_from_seed(seed, parameter_set)` return
  `KeyPair(public_key, secret_key)`.
- `sign` (hedged), `sign_deterministic`, `sign_prehash`, `sign_prehash_deterministic`
  take a `SecretKey`, the message and `context=b""` (0..255 bytes).
- `verify`, `verify_prehash` take a `PublicKey` and return `bool`.
- `PublicKey(parameter_set, data)`, `SecretKey(parameter_set, data)`
  (validated by the library), `Signature` (a `bytes` subclass).
- `Signer(secret_key, *, threads=0, cache_layers=2)` with the four signing
  methods, `public_key`, `close()`, and the `with` statement.
- Errors derive from `FastSlhDsaError` and carry `status` and `status_string`:
  `InvalidLengthError`, `ContextTooLongError`, `InvalidKeyError`
  (all `InvalidArgumentError`, a `ValueError`), `FaultDetectedError`,
  `RandomUnavailableError`, `ClosedError`, `SignerBusyError`,
  `ThreadStartError`, `LibraryLoadError`, `UnsupportedPlatformError`,
  `AbiMismatchError` (all `ImportError` at import time).

## What you cannot get wrong

- Hedged signing is the default; deterministic and pre-hash signing have their
  own names. Every signature is self-checked inside the library before it is
  returned; there is no switch to turn that off.
- Keys carry their parameter set, so a key and a set cannot disagree; a
  `SecretKey` is rejected where a `PublicKey` or a signature is expected, and
  raw integers or strings are rejected where an enum or bytes are expected.
- Importing a secret key checks it against its own PK.root.
- `verify` returns `False` for any invalid signature, including one of the
  wrong length; it raises only for programmer errors (context over 255 bytes).
- A `SecretKey` never shows its bytes in `repr`/`str`, refuses pickling,
  copying and JSON, lives in native memory and is zeroized on `close()`,
  `with` exit or collection; `export_bytes()` is the one explicit way out.
- Using a closed key or signer raises `ClosedError`; so does a Signer in a
  forked child.
- The package refuses to load a native library of another ABI version or of
  another platform.

## Inputs, threads and the GIL

Messages, contexts and signatures may be `bytes`, `bytearray` or
`memoryview`. `bytes` and writable contiguous buffers go to the library
without a copy (a `bytearray` cannot be resized during the call); other
buffers are copied once. Native calls release the GIL, so several Python
threads sign or verify in parallel. Free functions are thread-safe.

## Development

```sh
python3 scripts/test_install.py --git "file://$(git rev-parse --show-toplevel)" --python 3.9 --python 3.13
python3 scripts/test_install.py --source ../..          # current working tree
python3 examples/quickstart.py                          # after installing
```

See [PACKAGING.md](PACKAGING.md) for how the package is built.
