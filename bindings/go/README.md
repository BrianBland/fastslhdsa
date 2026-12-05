# fastslhdsa for Go

SLH-DSA (FIPS 205) signatures for Go, backed by the fastslhdsa native library
linked statically through cgo. All twelve parameter sets, hedged and
deterministic signing, HashSLH-DSA, and a multi-threaded `Signer` with a
verified cache. Signing is always fault-hardened inside the library.

## Install

```sh
go get github.com/gakonst/fastslhdsa/bindings/go@latest
```

A release tag (`bindings/go/vX.Y.Z`) carries the prebuilt static library for
every supported platform inside the module, so `go get` and `go build` need
nothing but Go (1.22 or newer) and the C compiler cgo already uses. Nothing is
downloaded at build or run time.

| GOOS/GOARCH | Library in the module | Note |
| --- | --- | --- |
| linux/amd64, linux/arm64 | `libfastslhdsa_linux_<arch>.a` | glibc 2.17 or newer |
| linux/amd64, linux/arm64 with `-tags fastslhdsa_musl` | `libfastslhdsa_linux_<arch>_musl.a` | musl (Alpine) |
| darwin/amd64, darwin/arm64 | `libfastslhdsa_darwin_<arch>.a` | |
| windows/amd64, windows/arm64 | `libfastslhdsa_windows_<arch>.a` | MinGW-w64 gcc or llvm-mingw as CC |

Any other platform, or `CGO_ENABLED=0`, fails to compile with an error that
names the requirement; a glibc build on musl (or the reverse) fails with a
`#error` that names the `fastslhdsa_musl` tag. There is no silent fallback.

### From a source checkout (unreleased commits)

Commits on the default branch do not carry the libraries. Build the one for
your machine with [Zig](https://ziglang.org) (the version in
`build.zig.zon`) and point your module at the checkout:

```sh
git clone https://github.com/gakonst/fastslhdsa
cd fastslhdsa/bindings/go && go generate   # zig build lib, copies libfastslhdsa_<os>_<arch>.a here
go mod edit -replace github.com/gakonst/fastslhdsa/bindings/go=/path/to/fastslhdsa/bindings/go   # in your module
```

## Quick start

```go
import fastslhdsa "github.com/gakonst/fastslhdsa/bindings/go"

publicKey, secretKey, err := fastslhdsa.GenerateKey(fastslhdsa.SHA2_128s)
signature, err := fastslhdsa.Sign(secretKey, message)
valid, err := fastslhdsa.Verify(publicKey, message, signature)
signature, err = fastslhdsa.Sign(secretKey, message, fastslhdsa.WithContext([]byte("app/v1")))
```

## Signer (fastest for many signatures)

```go
signer, err := fastslhdsa.NewSigner(secretKey) // threads: min(CPUs, 8); cache: 2 layers
if err != nil {
	return err
}
defer signer.Close() // stops threads, zeroizes and frees the native memory

for _, message := range messages {
	signature, err := signer.SignMessage(message, fastslhdsa.WithContext(context))
	...
}
```

`NewSigner(sk, fastslhdsa.WithThreads(n), fastslhdsa.WithCacheLayers(0..2))`
tunes it. Both `*SecretKey` and `*Signer` implement `crypto.Signer`
(the "digest" argument is the message; `*fastslhdsa.SignerOptions` carries a
context string and an optional `PreHash`).

## API

- `ParameterSet`: `SHA2_128s` (`Default`), `SHA2_128f`, ... `SHAKE_256f`;
  `ParseParameterSet("SLH-DSA-SHA2-128s")`, sizes via `PublicKeySize()` etc.
- `PreHash`: `PreHashSHA256` ... `PreHashSHAKE256`.
- `GenerateKey`, `GenerateKeyFromSeed`, `NewPublicKey`, `NewSecretKey`, `NewSignature`.
- `Sign` (hedged), `SignDeterministic`, `SignPreHash`, `SignPreHashDeterministic`.
- `Verify`, `VerifyPreHash` return `(bool, error)`.
- `Signer`: `SignMessage` (hedged), `SignDeterministic`, `SignPreHash`,
  `SignPreHashDeterministic`, `Sign` (crypto.Signer), `PublicKey`, `Close`.

## What you cannot get wrong

- Keys are typed: a `*SecretKey` does not compile where a `*PublicKey` is
  expected, raw bytes do not compile as a `Signature`, and an integer does not
  compile as a `ParameterSet` or `PreHash`. Each key carries its set.
- `NewSecretKey` checks the length and that the key is consistent
  (`ErrBadLength`, `ErrKeyInconsistent`); `NewPublicKey` checks the length.
- A secret key never prints: `%v`, `%#v`, `%x`, `String` are redacted;
  `json`, `gob`, text and binary marshalling return an error. Export it only
  with `Bytes()`; `Zeroize()` wipes it (a finalizer does too).
- Hedged signing is the default; deterministic and pre-hash signing have their
  own names. Pre-hash takes the message, so a wrong digest cannot be passed.
- `Verify` returns `false, nil` for every invalid signature, including one of
  the wrong length; it returns an error only for a bad argument (context over
  255 bytes), never `true` with an error.
- Every library status is a sentinel error usable with `errors.Is`
  (`ErrContextTooLong`, `ErrFaultDetected`, `ErrClosed`, ...). No input
  makes the package panic.
- A `Signer` lives in native memory that the Go garbage collector never moves.
  Its calls are serialised by a lock, so concurrent use is safe; after `Close`
  every call returns `ErrClosed`, and `Close` is idempotent.
- The package checks the native library's ABI version at start-up and refuses
  to run with a mismatched one.

## Tests

```sh
go generate && go test -race ./...    # in bindings/go of a checkout
```

They run the NIST ACVP vectors of `vectors/acvp` (keyGen for all sets;
deterministic sigGen and sigVer for SHA2-128s, all sets with
`FASTSLHDSA_ACVP_FULL=1`), a round trip of all twelve sets, the misuse cases
(including a program that must not compile), concurrency, and a cross-check
against the C API in `testdata/crosscheck.c`. `go run installtest.go -dist
<zig-out/dist>` installs the module from a git tag into a clean GOPATH and runs
all of it against the installed copy. `bench/ab.sh` compares the binding with
the C API.

They also run the conformance vectors of `vectors/formal` (generated by the
Lean FIPS 205 specification) for all twelve sets: `go test -run TestFormalVectors -v .`

The example: `go run ./example`.

## Performance

The binding adds one cgo call per operation and copies nothing but the
signature it returns. `bench/ab.sh` runs the C API (`testdata/bench.c`) and
the binding on the same static library, rounds interleaved. SHA2-128s, 11
rounds, Intel Xeon Platinum 8488C, benchmark-only CPUs (other jobs on the
other socket), one-thread runs pinned to two physical cores:

| Operation | C API min / median | Go binding min / median | Overhead (min) |
| --- | --- | --- | --- |
| Sign, one-shot | 59.35 / 59.37 ms | 59.32 / 59.36 ms | 0.0% |
| Signer.SignMessage, 1 thread | 44.72 / 44.77 ms | 44.67 / 44.83 ms | -0.1% |
| Signer.SignMessage, 4 threads on 5 cores | 11.28 / 11.28 ms | 11.29 / 11.30 ms | +0.1% |
| Signer.SignMessage, 4 threads on 4 cores | 11.26 / 11.27 ms | 13.27 / 13.38 ms | +17.9% |
| Verify | 39.9 / 42.6 us | 39.2 / 42.0 us | -1.8% |

A Signer whose threads fill every CPU the process may use competes with the
Go runtime's own threads (its scheduler wakes up around each long cgo call):
leave one CPU spare, or use fewer threads (`WithThreads`), and the overhead
disappears.

On AMD Zen 5 the library's own speed depends on where its code lands in the
executable (the same C benchmark varies from 35 to 98 ms per signature with
nothing but a padding object placed before the library), so a Go binary can
sign faster or slower than a C program linking the same library; that is a
property of the library's code layout, not of the binding.

## License

MIT OR Apache-2.0 (`LICENSE-MIT`, `LICENSE-APACHE`; the module carries its own
copies, since a Go module holds only its own directory).
