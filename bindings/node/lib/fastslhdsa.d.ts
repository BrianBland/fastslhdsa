// Types of fastslhdsa: SLH-DSA (FIPS 205) signatures.

declare const publicKeyBrand: unique symbol;
declare const secretKeyBrand: unique symbol;
declare const signatureBrand: unique symbol;

/** An SLH-DSA parameter set (FIPS 205 table 2). Only the constants exist. */
export declare class ParameterSet {
  private constructor();
  static readonly SHA2_128S: ParameterSet;
  static readonly SHA2_128F: ParameterSet;
  static readonly SHA2_192S: ParameterSet;
  static readonly SHA2_192F: ParameterSet;
  static readonly SHA2_256S: ParameterSet;
  static readonly SHA2_256F: ParameterSet;
  static readonly SHAKE_128S: ParameterSet;
  static readonly SHAKE_128F: ParameterSet;
  static readonly SHAKE_192S: ParameterSet;
  static readonly SHAKE_192F: ParameterSet;
  static readonly SHAKE_256S: ParameterSet;
  static readonly SHAKE_256F: ParameterSet;
  /** SLH-DSA-SHA2-128s. */
  static readonly DEFAULT: ParameterSet;
  /** The set named exactly name, such as "SLH-DSA-SHA2-128s"; ArgumentError otherwise. */
  static fromName(name: string): ParameterSet;
  static values(): ParameterSet[];
  /** "SLH-DSA-SHA2-128s" and so on. */
  readonly name: string;
  readonly publicKeyBytes: number;
  readonly secretKeyBytes: number;
  readonly signatureBytes: number;
  /** Length of a keygenFromSeed seed: SK.seed || SK.prf || PK.seed. */
  readonly seedBytes: number;
}

/** The hash function of HashSLH-DSA (FIPS 205 section 10.2). */
export declare class PreHash {
  private constructor();
  static readonly SHA2_256: PreHash;
  static readonly SHA2_384: PreHash;
  static readonly SHA2_512: PreHash;
  static readonly SHA2_224: PreHash;
  static readonly SHA2_512_224: PreHash;
  static readonly SHA2_512_256: PreHash;
  static readonly SHA3_224: PreHash;
  static readonly SHA3_256: PreHash;
  static readonly SHA3_384: PreHash;
  static readonly SHA3_512: PreHash;
  static readonly SHAKE_128: PreHash;
  static readonly SHAKE_256: PreHash;
  /** The function named exactly name, such as "SHA2-256" or "SHA2-512/224". */
  static fromName(name: string): PreHash;
  static values(): PreHash[];
  readonly name: string;
}

/** An SLH-DSA public key. */
export declare class PublicKey {
  private constructor();
  private readonly [publicKeyBrand]: true;
  /** A public key from its encoded bytes (copied); ArgumentError on a wrong length. */
  static fromBytes(set: ParameterSet, bytes: Uint8Array): PublicKey;
  readonly parameterSet: ParameterSet;
  /** A copy of the encoded key. */
  toBytes(): Uint8Array;
  equals(other: unknown): boolean;
}

/** An SLH-DSA secret key, checked against its PK.root. Never shown by
 * toString, JSON or inspection. close() (or using) wipes it. */
export declare class SecretKey {
  private constructor();
  private readonly [secretKeyBrand]: true;
  /** A secret key from its encoded bytes (copied and validated:
   * InvalidKeyError if PK.root does not match, ArgumentError on a wrong length). */
  static fromBytes(set: ParameterSet, bytes: Uint8Array): SecretKey;
  readonly parameterSet: ParameterSet;
  readonly publicKey: PublicKey;
  readonly closed: boolean;
  /** A copy of the encoded secret key; wipe it (fill(0)) when done. */
  exportBytes(): Uint8Array;
  /** Wipes the key; later use throws ClosedError. Idempotent. */
  close(): void;
  /** Same as close(). */
  zeroize(): void;
  [Symbol.dispose](): void;
}

/** An SLH-DSA signature. */
export declare class Signature {
  private constructor();
  private readonly [signatureBrand]: true;
  /** A signature from received bytes (copied). Any length: verify returns
   * false for a wrong-length signature. */
  static fromBytes(bytes: Uint8Array): Signature;
  readonly length: number;
  /** A copy of the signature bytes. */
  toBytes(): Uint8Array;
}

export interface KeyPair {
  readonly publicKey: PublicKey;
  readonly secretKey: SecretKey;
}

/** The optional context string ctx of FIPS 205: 0 to 255 bytes. */
export interface ContextOptions {
  readonly context?: Uint8Array;
}

export interface SignerOptions {
  /** 0 (default): min(logical CPUs, 8); 1: no extra thread; at most 16. WebAssembly: 0 or 1. */
  readonly threads?: number;
  /** Top hypertree layers to cache: 0, 1 or 2 (fastest signing). Default 2 for the
   * native addon, 1 for WebAssembly, where building 2 layers takes minutes. */
  readonly cacheLayers?: 0 | 1 | 2;
}

/** Repeated signing with one key: validated once, worker threads and a
 * verified layer cache. One call at a time: async calls queue; a sync call
 * while one is pending throws BusyError. close() / using zeroizes it. */
export declare class Signer {
  /** Builds the signer synchronously (with the cache this takes longer than one signature). */
  constructor(secretKey: SecretKey, options?: SignerOptions);
  /** Builds the signer on the thread pool. */
  static create(secretKey: SecretKey, options?: SignerOptions): Promise<Signer>;
  readonly parameterSet: ParameterSet;
  readonly publicKey: PublicKey;
  readonly closed: boolean;
  /** Hedged signature (the default). */
  sign(message: Uint8Array, options?: ContextOptions): Signature;
  /** Deterministic signature: same message and context, same bytes. */
  signDeterministic(message: Uint8Array, options?: ContextOptions): Signature;
  /** Hedged HashSLH-DSA: the library hashes message with preHash. */
  signPrehash(message: Uint8Array, preHash: PreHash, options?: ContextOptions): Signature;
  signPrehashDeterministic(message: Uint8Array, preHash: PreHash, options?: ContextOptions): Signature;
  signAsync(message: Uint8Array, options?: ContextOptions): Promise<Signature>;
  signDeterministicAsync(message: Uint8Array, options?: ContextOptions): Promise<Signature>;
  signPrehashAsync(message: Uint8Array, preHash: PreHash, options?: ContextOptions): Promise<Signature>;
  signPrehashDeterministicAsync(message: Uint8Array, preHash: PreHash, options?: ContextOptions): Promise<Signature>;
  /** Joins the threads and zeroizes; idempotent. BusyError while an async call is pending. */
  close(): void;
  /** Waits for pending async calls, then closes. */
  closeAsync(): Promise<void>;
  [Symbol.dispose](): void;
  [Symbol.asyncDispose](): Promise<void>;
}

/** A fresh key pair from OS randomness (default set SLH-DSA-SHA2-128s). */
export declare function keygen(set?: ParameterSet): KeyPair;
export declare function keygenAsync(set?: ParameterSet): Promise<KeyPair>;
/** The key pair of seed = SK.seed || SK.prf || PK.seed (set.seedBytes bytes). */
export declare function keygenFromSeed(set: ParameterSet, seed: Uint8Array): KeyPair;

/** Hedged SLH-DSA signature (the FIPS 205 default). */
export declare function sign(secretKey: SecretKey, message: Uint8Array, options?: ContextOptions): Signature;
/** Deterministic SLH-DSA signature. */
export declare function signDeterministic(secretKey: SecretKey, message: Uint8Array, options?: ContextOptions): Signature;
/** Hedged HashSLH-DSA signature of message, hashed by the library with preHash. */
export declare function signPrehash(secretKey: SecretKey, message: Uint8Array, preHash: PreHash, options?: ContextOptions): Signature;
export declare function signPrehashDeterministic(secretKey: SecretKey, message: Uint8Array, preHash: PreHash, options?: ContextOptions): Signature;
export declare function signAsync(secretKey: SecretKey, message: Uint8Array, options?: ContextOptions): Promise<Signature>;
export declare function signDeterministicAsync(secretKey: SecretKey, message: Uint8Array, options?: ContextOptions): Promise<Signature>;
export declare function signPrehashAsync(secretKey: SecretKey, message: Uint8Array, preHash: PreHash, options?: ContextOptions): Promise<Signature>;
export declare function signPrehashDeterministicAsync(secretKey: SecretKey, message: Uint8Array, preHash: PreHash, options?: ContextOptions): Promise<Signature>;

/** true for a valid signature; false for an invalid one, of any length.
 * Throws only on programmer errors (e.g. a context over 255 bytes). */
export declare function verify(publicKey: PublicKey, message: Uint8Array, signature: Signature | Uint8Array, options?: ContextOptions): boolean;
export declare function verifyPrehash(publicKey: PublicKey, message: Uint8Array, signature: Signature | Uint8Array, preHash: PreHash, options?: ContextOptions): boolean;
export declare function verifyAsync(publicKey: PublicKey, message: Uint8Array, signature: Signature | Uint8Array, options?: ContextOptions): Promise<boolean>;
export declare function verifyPrehashAsync(publicKey: PublicKey, message: Uint8Array, signature: Signature | Uint8Array, preHash: PreHash, options?: ContextOptions): Promise<boolean>;

/** Library statuses (include/fastslhdsa.h). */
export declare const Status: Readonly<{
  OK: 0; ERR_INVALID_SIGNATURE: -1; ERR_BAD_PARAM: -2; ERR_BAD_LENGTH: -3; ERR_NULL_POINTER: -4;
  ERR_CONTEXT_TOO_LONG: -5; ERR_KEY_INCONSISTENT: -6; ERR_FAULT_DETECTED: -7; ERR_CACHE_MISMATCH: -8;
  ERR_RANDOM_UNAVAILABLE: -9; ERR_BUFFER_TOO_SMALL: -10; ERR_BUSY: -11; ERR_ABI_MISMATCH: -12;
  ERR_BAD_HANDLE: -13; ERR_OVERLAP: -14; ERR_BAD_THREAD_COUNT: -15; ERR_THREAD_START_FAILED: -16;
  ERR_BINDING_INVARIANT: -1000;
}>;

/** Every library failure; status and code name the FASTSLHDSA_ERR_* value. */
export declare class FastSlhDsaError extends Error {
  readonly status: number;
  readonly code: string;
}
/** A bad argument: wrong length, unknown set, context over 255 bytes. */
export declare class ArgumentError extends FastSlhDsaError {}
/** The secret key does not match its PK.root. */
export declare class InvalidKeyError extends FastSlhDsaError {}
/** A signing self-check failed; nothing was released. Retrying is allowed. */
export declare class FaultDetectedError extends FastSlhDsaError {}
export declare class RandomUnavailableError extends FastSlhDsaError {}
/** Concurrent use of one signer. */
export declare class BusyError extends FastSlhDsaError {}
/** Use after close. */
export declare class ClosedError extends FastSlhDsaError {}
export declare class AbiMismatchError extends FastSlhDsaError {}

export declare const info: Readonly<{
  /** "native" (Node-API addon) or "wasm". */
  backend: 'native' | 'wasm';
  version: string;
  abiVersion: number;
  /** SHA-256 code path the library picked for this CPU. */
  cpuVariant: string;
}>;

export declare const CONTEXT_BYTES_MAX: 255;
