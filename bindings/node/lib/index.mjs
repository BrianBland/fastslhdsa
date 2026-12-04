// Node.js entry point (ESM): the same objects as the CommonJS entry, so
// keys and errors are interchangeable between import and require.
import api from './index.cjs';

export const {
  ParameterSet, PreHash, PublicKey, SecretKey, Signature, Signer,
  keygen, keygenAsync, keygenFromSeed,
  sign, signDeterministic, signPrehash, signPrehashDeterministic,
  signAsync, signDeterministicAsync, signPrehashAsync, signPrehashDeterministicAsync,
  verify, verifyPrehash, verifyAsync, verifyPrehashAsync,
  FastSlhDsaError, ArgumentError, InvalidKeyError, FaultDetectedError, RandomUnavailableError,
  BusyError, ClosedError, AbiMismatchError, Status, info, CONTEXT_BYTES_MAX,
} = api;
