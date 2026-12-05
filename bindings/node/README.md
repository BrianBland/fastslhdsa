# fastslhdsa for JavaScript

SLH-DSA (FIPS 205) post-quantum signatures for Node.js (a Node-API addon),
browsers, Deno and Bun (WebAssembly), with TypeScript types. Byte-identical
to FIPS 205; every signature is self-checked before it is returned.

## Install

The package lives in `bindings/node` of the repository. npm cannot install
a subdirectory of a git repository, so build it from a clone (needs Node 18+
and Zig 0.17.1: [zig](https://ziglang.org/download/) on `PATH`, `ZIG=/path/to/zig`, or
`pip install ziglang==0.17.1`, which the build finds as `python3 -m ziglang`):

```sh
git clone --depth 1 https://github.com/gakonst/fastslhdsa
cd fastslhdsa/bindings/node && npm install && npm pack   # builds the addon and the wasm module
cd /your/project && npm install /path/to/fastslhdsa/bindings/node/fastslhdsa-0.1.0.tgz
```

The tarball holds the addon of the machine that built it plus the wasm module
and installs offline. pnpm installs the subdirectory straight from git (same
Zig requirement; pnpm builds it in its clone, and asks you to allow that build
script, as for every git dependency with one):
`pnpm add "github:gakonst/fastslhdsa#path:/bindings/node"`.
Nothing is ever downloaded at install or run time; without Zig the build
stops with a message saying what to install.

## Quick start

```js
import { keygen, sign, verify } from 'fastslhdsa';

const { publicKey, secretKey } = keygen();            // SLH-DSA-SHA2-128s
const message = new TextEncoder().encode('hello');
const signature = sign(secretKey, message);           // hedged (randomized)
console.log(verify(publicKey, message, signature));   // true
```

## Signer: the fast path for many signatures

```js
import { ParameterSet, SecretKey, Signer, keygen, verify } from 'fastslhdsa';

const { secretKey } = keygen(ParameterSet.SHA2_128S);
using signer = new Signer(secretKey, { threads: 0, cacheLayers: 2 }); // or: await Signer.create(...)
const signature = signer.sign(message, { context: new TextEncoder().encode('app-v1') });
const later = await signer.signAsync(message);         // on the libuv thread pool
verify(signer.publicKey, message, signature, { context: new TextEncoder().encode('app-v1') });
// leaving the block (or signer.close()) joins the threads and zeroizes the signer
```

Without `using` (Node < 24), call `signer.close()` (or `await signer.closeAsync()`) in a `finally`.
`cacheLayers` defaults to 2 in Node.js and to 1 with WebAssembly, where the
single-threaded portable code takes minutes to build two layers.
TypeScript: the types use `Symbol.dispose`; compile with `lib` including
`esnext.disposable` (or `esnext`), or `skipLibCheck`.

Everything else: `signDeterministic`, `signPrehash(secretKey, message, PreHash.SHA2_256)`,
`signPrehashDeterministic`, `verifyPrehash`, `keygenFromSeed(set, seed)`,
`SecretKey.fromBytes(set, bytes)`, `PublicKey.fromBytes(set, bytes)`,
`Signature.fromBytes(bytes)`, and an `...Async` variant of every signing,
verification and key generation function. All twelve parameter sets are
`ParameterSet.SHA2_128S` ... `ParameterSet.SHAKE_256F`. See [examples/](examples/).

## Where it runs

| Runtime | Entry `fastslhdsa` | Notes |
| --- | --- | --- |
| Node.js 18+ (linux x64/arm64 glibc and musl, macOS x64/arm64, Windows x64/arm64) | native addon | async functions run on the libuv pool; a missing addon is an error, never a silent switch to wasm |
| Browsers, Deno, Bun | WebAssembly | single-threaded; the async functions run on the calling thread |
| any, explicitly | `import ... from 'fastslhdsa/wasm'` | ESM with top-level await |

`info.backend` says which one is loaded; `info.cpuVariant` the SHA-256 code path.

## What you cannot get wrong

- Keys and signatures are classes: a `SecretKey` where a `PublicKey` is
  expected (or raw bytes for either) is a `TypeError`, and a TypeScript error.
- Parameter sets and pre-hash functions are constants, never integers or strings.
- A secret key is validated (PK.root recomputed) when it is made, never
  printed by `toString`, `JSON.stringify` or `console.log`, leaves only
  through `exportBytes()`, and is wiped by `close()`, `using` or garbage collection.
- Hedged signing is the default; deterministic signing and pre-hashing have their own names.
- `verify` returns `false` for any bad signature, including one of the wrong
  length; it throws only for programmer errors (wrong-length public key,
  context over 255 bytes).
- Every library failure is a typed error (`ArgumentError`, `InvalidKeyError`,
  `FaultDetectedError`, `RandomUnavailableError`, `BusyError`, `ClosedError`)
  with `status`, `code` and the library's message.
- A signer runs one call at a time: async calls queue; a sync call or
  `close()` while one is pending throws `BusyError`; use after close throws `ClosedError`.
- Inputs are copied before async work starts, so changing a buffer you passed cannot change a signature.
- Unknown option names (`{ ctx }` instead of `{ context }`) throw.

## Performance

SLH-DSA-SHA2-128s through the binding against the C API on the same library
build (bench/ab.sh: 11 interleaved runs of 50 iterations, median of per-run
medians, pinned to 4 physical cores of a Xeon Platinum 8488C):

| | C API | Node binding | overhead |
| --- | --- | --- | --- |
| sign, one-shot | 60.51 ms | 60.52 ms | +0.01% |
| sign, Signer, 1 thread | 45.56 ms | 45.57 ms | +0.02% |
| sign, Signer, 4 threads | 11.50 ms | 11.55 ms | +0.44% |
| verify | 42.0 µs | 42.3 µs | +0.8% |

The WebAssembly build (portable code, one thread) on the same machine: sign
1.21 s one-shot, 0.90 s with a one-layer Signer, verify 0.59 ms.

## Tests and benchmarks

```sh
npm run build:native   # Zig build of the library, addon, wasm module and C helper
npm test               # ACVP vectors, all 12 sets, misuse cases, native/wasm/C cross-checks
npm run bench
```

`FASTSLHDSA_KAT=full npm test` runs every ACVP case of every set (the default runs all of SHA2-128s and two per group of the others).
