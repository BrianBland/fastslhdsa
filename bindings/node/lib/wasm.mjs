// WebAssembly entry point: browsers, Deno, Bun, and fastslhdsa/wasm in Node.
// Single-threaded; the async functions run on the calling thread.
import { createApi } from './core.mjs';
import { instantiate } from './wasm-backend.mjs';

const api = createApi(await instantiate(new URL('./fastslhdsa.wasm', import.meta.url)), 'wasm');

export const {
  ParameterSet, PreHash, PublicKey, SecretKey, Signature, Signer,
  keygen, keygenAsync, keygenFromSeed,
  sign, signDeterministic, signPrehash, signPrehashDeterministic,
  signAsync, signDeterministicAsync, signPrehashAsync, signPrehashDeterministicAsync,
  verify, verifyPrehash, verifyAsync, verifyPrehashAsync,
  FastSlhDsaError, ArgumentError, InvalidKeyError, FaultDetectedError, RandomUnavailableError,
  BusyError, ClosedError, AbiMismatchError, Status, info, CONTEXT_BYTES_MAX,
} = api;
