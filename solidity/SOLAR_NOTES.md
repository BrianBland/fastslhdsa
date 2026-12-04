# Solar notes

Solar is the Solidity compiler from paradigmxyz/solar. Versions used: Solar
0.3.1 (commit a849fe3d, the binary foundryup installs with Foundry v1.10.1, and
the standalone release binary), against solc 0.8.38.

## What works today

- `forge build --use solar` compiles every contract here, the libraries, the
  verifiers, the tests and the script. Forge prints "Compiling 21 files with
  Solar 0.8.39" (Solar's language version) although foundry.toml pins solc
  0.8.38; the pragma `^0.8.24` accepts both.
- `forge test --use solar` runs the whole test-suite, all suites pass:
  ACVP for the reference and the optimised verifier on all six sets, fixtures,
  fuzzing, the invariant, the gas-limit sweep, SHA-512 and Keccak-f checks.
  solidity/check runs it with a separate output directory
  (`FOUNDRY_OUT=out-solar FOUNDRY_CACHE_PATH=cache-solar`) and with gas snapshots
  disabled (`FORGE_SNAPSHOT_EMIT=false`), since the checked-in snapshots are solc's.
- The standalone CLI: `solar src/SLHDSAVerifier.sol --emit=abi,bin --out-dir out`
  writes combined.json and warns "code generation is experimental";
  `solar src/*.sol --stop-after=analysis` parses and type-checks.
- Constructs used and accepted: memory-safe inline assembly with Yul
  functions, file and library constants referenced from inline assembly,
  `mcopy`, calldata slices (`signature[:0]`), `bytes.concat`, `abi.encodeCall`,
  `try`/`catch` with a gas limit, fixed-size array literals of 80 elements,
  wildcard imports, osaka as the EVM version.

## Differences against solc 0.8.38

Compile time, clean `forge build --force` of the whole project, 9 runs
interleaved, 4 vCPUs shared with other jobs (load average 34 to 49):
solc median 7.28 s (min 5.67 s), Solar median 1.91 s (min 1.35 s).

Runtime bytecode size: SLHDSAVerifier 17,797 bytes with solc, 14,956 with
Solar (before the SHA-512 rounds were unrolled: 6,446 and 5,117);
ReferenceHarness 11,593 and 9,199.

Gas of verify (median over the fixtures, same source):

| Set | solc | Solar | change |
|---|---|---|---|
| SHA2-128s | 675,926 | 645,514 | -4.5% |
| SHA2-128f | 1,964,950 | 1,881,584 | -4.2% |
| SHA2-192s | 19,050,664 | 16,223,796 | -14.8% |
| SHA2-192f | 29,529,804 | 25,291,474 | -14.4% |
| SHA2-256s | 26,491,872 | 22,568,014 | -14.8% |
| SHA2-256f | 36,331,466 | 31,048,838 | -14.5% |
| reference SHA2-128s | 24,366,653 | 6,369,465 | -73.9% |
| Yul Keccak-f[1600] | 111,651 | 97,385 | -12.8% |

The optimised verifier is almost all inline assembly, and Solar still saves
4% on the SHA-256 sets and 15% on the SHA-512 ones (its stack scheduling of
the unrolled rounds); the plain-Solidity reference is four times cheaper.
Under Solar SHA2-192s fits the 16,777,216 per-transaction gas cap of
EIP-7825, which it does not with solc.

Diagnostics: Solar reports the same state-mutability warnings (2018) as solc,
in its own format.

## Problems found

None: no construct was rejected, no test result differed between the
compilers, and no miscompilation showed in the differential, ACVP or fixture
tests. solc remains the reference compiler for the checked-in gas snapshots.
