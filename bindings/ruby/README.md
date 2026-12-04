# fastslhdsa for Ruby

Ruby bindings to [fastslhdsa](../../README.md): fast SLH-DSA (FIPS 205)
signatures, all 12 parameter sets, signing always fault-hardened. Uses
Fiddle from Ruby's standard library: no C extension to compile, the GVL is
released while the library works. Ruby 3.1 or newer.

## Install

From the git repository with Bundler (builds the native library with
[Zig](https://ziglang.org/download/) 0.17.1 or newer, which must be on
`PATH` or in `$ZIG`; nothing is downloaded):

```ruby
# Gemfile
gem "fastslhdsa", git: "https://github.com/gakonst/fastslhdsa", glob: "bindings/ruby/*.gemspec"
```

```sh
bundle install
```

Pin a commit with `ref:` for reproducible builds. Without Zig the install
stops with a message saying so. To use a library you built yourself, set
`FASTSLHDSA_LIBRARY_PATH=/path/to/libfastslhdsa.so` (checked against the
ABI version at load like the bundled one).

## Quick start

```ruby
require "fastslhdsa"

public_key, secret_key = FastSLHDSA.keygen                     # SLH-DSA-SHA2-128s
signature = FastSLHDSA.sign(secret_key, "message")             # hedged (randomized)
FastSLHDSA.verify(public_key, "message", signature)            # => true
FastSLHDSA.verify(public_key, "tampered", signature)           # => false
```

Other sets: `FastSLHDSA.keygen(:shake_256f)` (or
`FastSLHDSA::ParameterSet::SHAKE_256F`). Context strings (0..255 bytes):
`sign(sk, msg, context: "app v1")`, and the same `context:` to `verify`.
Deterministic signing: `FastSLHDSA.sign_deterministic`. HashSLH-DSA:
`FastSLHDSA.sign_prehash(sk, msg, :sha2_256)` and
`FastSLHDSA.verify_prehash(pk, msg, sig, :sha2_256)` (pass the message; the
library hashes it).

## Signer: many signatures with one key

```ruby
FastSLHDSA::Signer.open(secret_key, threads: 0, cache_layers: 2) do |signer|
  signatures = messages.map { |message| signer.sign(message) }
end # always closed: threads joined, signer memory zeroized
```

A Signer validates the key once, signs on its own threads (0 = up to 8)
and caches the top hypertree layers. One signature at a time per Signer:
calls from several Ruby threads are serialised by a lock. Without a block,
call `signer.close` (idempotent; the GC also closes it).

## Keys and bytes

```ruby
bytes = secret_key.to_bytes                                  # explicit export only
secret_key = FastSLHDSA::SecretKey.new(bytes, :sha2_128s)    # validated against its PK.root
public_key = FastSLHDSA::PublicKey.new(pk_bytes, :sha2_128s)
secret_key.zeroize!                                          # wipe now; later use raises ClosedError
```

All Strings in and out are binary (ASCII-8BIT); a message is its bytes,
whatever its encoding.

## What you cannot get wrong

- A `SecretKey` cannot be passed where a `PublicKey` is expected (or raw
  bytes where either is): `TypeError`.
- Parameter sets and pre-hash functions are objects or Symbols; integers
  and unknown names raise.
- A secret key never shows up in `inspect`, `to_s`, `pp` or logs; `to_json`,
  `Marshal`, YAML and `dup` raise. Its bytes live in native memory and are
  wiped by `zeroize!` or the GC.
- Constructors check lengths and key consistency (`LengthError`,
  `InvalidKeyError`).
- `verify` returns `false` for any bad signature (tampered, wrong key,
  context or length) and raises only for programmer errors (wrong key type,
  context over 255 bytes, a `Signature` of another parameter set).
- Every library failure is a `FastSLHDSA::Error` subclass carrying
  `#status` and the library's message; `FaultDetectedError` means a
  signing self-check caught a fault and nothing was released.
- Hedged signing is the default; deterministic signing is a separately
  named method.
- Use after `close`/`zeroize!` raises `ClosedError`; `close` waits for a
  signature in progress.
- The gem checks the library's ABI version at load and refuses a mismatch.

Errors: `FastSLHDSA::Error` > `InvalidArgumentError` (`LengthError`,
`ContextTooLongError`, `ThreadCountError`, `ParameterSetMismatchError`),
`InvalidKeyError`, `FaultDetectedError` (`CacheMismatchError`),
`RandomUnavailableError`, `BusyError`, `ClosedError`, `ThreadStartError`,
`LibraryError` (`UnsupportedPlatformError`, `AbiMismatchError`).

Types: RBS signatures in `sig/fastslhdsa.rbs`. Example:
`ruby -Ilib examples/quickstart.rb`.

## Performance

Measured on an AMD EPYC 9255 (Zen 5, AVX-512 + SHA-NI) Linux box shared
with other jobs, SLH-DSA-SHA2-128s, interleaved C API vs binding
(`ruby bench/compare.rb bench/c_bench 9`, medians of 9 alternating runs):
verify 42.3 us (C) vs 43.8 us (Ruby), +3.5%. The binding's fixed cost per
call is about 2.5 us (`FastSLHDSA.verify` with an empty signature, minimum
of 5 x 20,000 calls), under 0.02% of a 15-80 ms signature; signing
medians (one-shot, Signer with 1 and 4 threads) were within the box's
run-to-run noise (+-30%) of the C API.

## Development

```sh
cd bindings/ruby
rake test           # builds the library with zig into lib/fastslhdsa/native/, runs all tests
rake test_git       # Bundler git: + glob: install of this checkout into a temp project, then the tests
rake bench          # latency through the binding
```

`FASTSLHDSA_ACVP_ALL=1` runs the ACVP signature generation vectors of all
12 sets (default: SHA2-128s, SHA2-128f, SHAKE-128s). test/formal_test.rb runs the
conformance vectors of vectors/formal (`ruby -Ilib test/formal_test.rb`). Packaging:
[PACKAGING.md](PACKAGING.md).
