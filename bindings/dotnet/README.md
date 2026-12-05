# FastSlhDsa for .NET

SLH-DSA (FIPS 205) post-quantum signatures for .NET 8+, on the
[fastslhdsa](https://github.com/gakonst/fastslhdsa) native library: all 12 parameter sets,
hedged and deterministic signing, HashSLH-DSA, and a multi-threaded `Signer` with a verified
cache. Every signature is self-checked before it is released.

## Install

From git (builds the native library from source; needs the .NET 8 SDK and
[Zig 0.17.1](https://ziglang.org/download/) on `PATH` or in `ZIG`):

```sh
git submodule add https://github.com/gakonst/fastslhdsa external/fastslhdsa   # or git clone
dotnet add reference external/fastslhdsa/bindings/dotnet/src/FastSlhDsa/FastSlhDsa.csproj
```

The first build runs `zig build lib` and copies the library next to your application. To
make a package for a local feed instead: `bindings/dotnet/scripts/pack.sh ./packages`, then
`dotnet add package FastSlhDsa --source ./packages`. A package built from
`zig build dist` output (`scripts/pack.sh ./packages zig-out/dist`) carries the native
libraries of linux-x64/arm64 (glibc and musl), osx-x64/arm64 and win-x64/arm64 and needs no Zig.

## Quick start

```csharp
using FastSlhDsa;

using SecretKey key = Fips205.GenerateKey();                       // SLH-DSA-SHA2-128s
byte[] message = "hello"u8.ToArray();
Signature signature = Fips205.Sign(key, message);                   // hedged
bool valid = Fips205.Verify(key.PublicKey, message, signature);     // false if invalid
Signature again = Fips205.SignDeterministic(key, message, context: "app/v1"u8);
```

Other sets: `Fips205.GenerateKey(SlhDsaParameterSet.Shake_256f)`. Keys and signatures
round-trip with `PublicKey.FromBytes`, `SecretKey.FromBytes` (validated),
`Signature.FromBytes`, `ToArray()` and `secretKey.ExportBytes()`.

## Signer: many signatures, one key

```csharp
using SecretKey key = SecretKey.FromBytes(SlhDsaParameterSet.Sha2_128s, storedKeyBytes);
using var signer = new Signer(key);            // threads: min(CPUs, 8), cache: 2 layers
Signature signature = signer.Sign(message);    // also SignDeterministic, SignPreHash, SignInto
bool valid = Fips205.Verify(signer.PublicKey, message, signature);
```

A `Signer` is thread-safe: calls from many threads take turns, each using all of the
signer's threads. Creating one with a cache costs more than one signature; keep it.

## What you cannot get wrong

- Hedged signing is the default; deterministic and pre-hash signing have their own names.
- `PublicKey`, `SecretKey` and `Signature` are distinct types that know their parameter
  set; lengths and key consistency are checked when they are created.
- A secret key lives in native memory the garbage collector never moves or copies.
  `ToString`, the debugger and JSON serialisation never show it; `Dispose` (or the
  finalizer) zeroizes it; export is the explicit `ExportBytes`/`CopyTo`.
- `Verify` returns `false` for any invalid signature, including a wrong length; it throws
  only for programmer errors (a context over 255 bytes, a signature of another set).
- Every library error is a typed `SlhDsaException` (a `CryptographicException`) with the
  library's status and message: `SlhDsaArgumentException`, `SlhDsaInvalidKeyException`,
  `SlhDsaFaultDetectedException`, `SlhDsaRandomUnavailableException`, `SlhDsaLibraryException`.
- Use after `Dispose` throws `ObjectDisposedException`; disposing while another thread
  signs waits for that call. Undefined enum values are rejected.
- The native library's ABI version is checked at load; an unsupported platform or a missing
  library is a clear `SlhDsaLibraryException`. Nothing is downloaded.

## Overhead

The binding adds no copies: inputs are pinned spans, outputs are written in place. Measured
with `scripts/bench.sh 9` (SLH-DSA-SHA2-128s, C and .NET runs interleaved on the same shared
library, median of 9 run medians, Xeon Platinum 8488C, `avx512_sha` path, pinned cores):

| operation | C | .NET | overhead |
| --- | --- | --- | --- |
| sign, one-shot (1 thread) | 60,501 µs | 60,510 µs | +0.01% |
| Signer, 1 thread, 2 cached layers | 45,568 µs | 45,576 µs | +0.02% |
| Signer, 4 threads, 2 cached layers | 11,493 µs | 11,498 µs | +0.05% |
| verify | 42.7 µs | 43.3 µs | +1.4% |

## Tests and benchmarks

```sh
bindings/dotnet/scripts/test.sh                 # ACVP vectors, all 12 sets, misuse, concurrency
FASTSLHDSA_KAT=full bindings/dotnet/scripts/test.sh
dotnet run --project bindings/dotnet/examples/Quickstart -c Release
bindings/dotnet/scripts/bench.sh                # binding vs C, interleaved
```
