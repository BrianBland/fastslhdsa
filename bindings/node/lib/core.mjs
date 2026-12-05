// fastslhdsa: SLH-DSA (FIPS 205) for JavaScript. The typed API over a
// backend (the Node-API addon or the WebAssembly module), which mirrors the
// C ABI: integers and Uint8Arrays in, a library status out.
//
// This file is the one source of the API. scripts/build.mjs derives
// lib/core.cjs from it; nothing else differs between the two.

/** ABI version of include/fastslhdsa.h this binding is written for. */
const ABI_VERSION = 1;
const CONTEXT_BYTES_MAX = 255;
const THREADS_MAX = 16;
const CACHE_LAYERS_MAX = 2;
/** Default cache layers: 2 is fastest per signature; building it takes a
 * second natively but minutes in single-threaded portable WebAssembly, where
 * the default is 1. */
const CACHE_LAYERS_DEFAULT_NATIVE = 2;
const CACHE_LAYERS_DEFAULT_WASM = 1;
const MODE_HEDGED = 0;
const MODE_DETERMINISTIC = 1;
const PREHASH_PURE = 0;

/** Library statuses (include/fastslhdsa.h). */
const Status = Object.freeze({
  OK: 0,
  ERR_INVALID_SIGNATURE: -1,
  ERR_BAD_PARAM: -2,
  ERR_BAD_LENGTH: -3,
  ERR_NULL_POINTER: -4,
  ERR_CONTEXT_TOO_LONG: -5,
  ERR_KEY_INCONSISTENT: -6,
  ERR_FAULT_DETECTED: -7,
  ERR_CACHE_MISMATCH: -8,
  ERR_RANDOM_UNAVAILABLE: -9,
  ERR_BUFFER_TOO_SMALL: -10,
  ERR_BUSY: -11,
  ERR_ABI_MISMATCH: -12,
  ERR_BAD_HANDLE: -13,
  ERR_OVERLAP: -14,
  ERR_BAD_THREAD_COUNT: -15,
  ERR_THREAD_START_FAILED: -16,
  /** Not a library status: the binding saw the library or runtime break its contract. */
  ERR_BINDING_INVARIANT: -1000,
});

const statusNames = new Map(Object.entries(Status).map(([name, value]) => [value, name]));
const disposeSymbol = Symbol.dispose ?? Symbol.for('Symbol.dispose');
const asyncDisposeSymbol = Symbol.asyncDispose ?? Symbol.for('Symbol.asyncDispose');
const inspectSymbol = Symbol.for('nodejs.util.inspect.custom');
/** Guards constructors that only this module may call. */
const internal = Symbol('fastslhdsa.internal');

// ------------------------------------------------------------ errors

/** Base class of every error carrying a library status. */
class FastSlhDsaError extends Error {
  constructor(status, message) {
    super(message);
    this.name = new.target.name;
    /** The library status (a negative FASTSLHDSA_ERR_* value). */
    this.status = status;
    /** The status name, such as "ERR_BAD_LENGTH". */
    this.code = statusNames.get(status) ?? 'ERR_UNKNOWN';
  }
}
/** A bad argument: wrong length, unknown set, context over 255 bytes, ... */
class ArgumentError extends FastSlhDsaError {}
/** The secret key does not match its PK.root. */
class InvalidKeyError extends FastSlhDsaError {}
/** A signing self-check failed; nothing was released. Retrying is allowed;
 * repeated failures mean broken hardware. */
class FaultDetectedError extends FastSlhDsaError {}
/** The operating system's random source failed. */
class RandomUnavailableError extends FastSlhDsaError {}
/** Another call is using this signer right now. */
class BusyError extends FastSlhDsaError {}
/** The signer (or secret key) was closed. */
class ClosedError extends FastSlhDsaError {}
/** The loaded library has a different ABI version. */
class AbiMismatchError extends FastSlhDsaError {}

function errorClass(status) {
  switch (status) {
    case Status.ERR_KEY_INCONSISTENT: return InvalidKeyError;
    case Status.ERR_FAULT_DETECTED:
    case Status.ERR_CACHE_MISMATCH: return FaultDetectedError;
    case Status.ERR_RANDOM_UNAVAILABLE: return RandomUnavailableError;
    case Status.ERR_BUSY: return BusyError;
    case Status.ERR_BAD_HANDLE: return ClosedError;
    case Status.ERR_ABI_MISMATCH: return AbiMismatchError;
    case Status.ERR_THREAD_START_FAILED:
    case Status.ERR_BINDING_INVARIANT: return FastSlhDsaError;
    default: return ArgumentError;
  }
}

// ------------------------------------------------------------ enums

/** An SLH-DSA parameter set (FIPS 205 table 2). Only the twelve instances
 * below exist; compare with ===. */
class ParameterSet {
  #id;
  #name;
  #sizes;
  constructor(token, id, name, publicKeyBytes, secretKeyBytes, signatureBytes, seedBytes) {
    if (token !== internal) throw new TypeError('ParameterSet: use one of the ParameterSet constants');
    this.#id = id;
    this.#name = name;
    this.#sizes = Object.freeze({ publicKeyBytes, secretKeyBytes, signatureBytes, seedBytes });
    Object.freeze(this);
  }
  /** "SLH-DSA-SHA2-128s" and so on. */
  get name() { return this.#name; }
  get publicKeyBytes() { return this.#sizes.publicKeyBytes; }
  get secretKeyBytes() { return this.#sizes.secretKeyBytes; }
  get signatureBytes() { return this.#sizes.signatureBytes; }
  /** keygenFromSeed seed length: SK.seed || SK.prf || PK.seed. */
  get seedBytes() { return this.#sizes.seedBytes; }
  toString() { return this.#name; }
  toJSON() { return this.#name; }
  [inspectSymbol]() { return 'ParameterSet(' + this.#name + ')'; }
  /** The set named exactly name, such as "SLH-DSA-SHA2-128s". */
  static fromName(name) {
    if (typeof name !== 'string') throw new TypeError('ParameterSet.fromName: name must be a string');
    const set = parameterSets.find((candidate) => candidate.name === name);
    if (set === undefined) throw new ArgumentError(Status.ERR_BAD_PARAM, 'unknown parameter set: ' + JSON.stringify(name));
    return set;
  }
  static values() { return parameterSets.slice(); }
  static idOf(set) { return set.#id; }
  static isParameterSet(value) { return typeof value === 'object' && value !== null && #id in value; }
}

const parameterSetTable = [
  ['SHA2_128S', 1, 'SLH-DSA-SHA2-128s', 32, 64, 7856, 48],
  ['SHA2_128F', 2, 'SLH-DSA-SHA2-128f', 32, 64, 17088, 48],
  ['SHA2_192S', 3, 'SLH-DSA-SHA2-192s', 48, 96, 16224, 72],
  ['SHA2_192F', 4, 'SLH-DSA-SHA2-192f', 48, 96, 35664, 72],
  ['SHA2_256S', 5, 'SLH-DSA-SHA2-256s', 64, 128, 29792, 96],
  ['SHA2_256F', 6, 'SLH-DSA-SHA2-256f', 64, 128, 49856, 96],
  ['SHAKE_128S', 7, 'SLH-DSA-SHAKE-128s', 32, 64, 7856, 48],
  ['SHAKE_128F', 8, 'SLH-DSA-SHAKE-128f', 32, 64, 17088, 48],
  ['SHAKE_192S', 9, 'SLH-DSA-SHAKE-192s', 48, 96, 16224, 72],
  ['SHAKE_192F', 10, 'SLH-DSA-SHAKE-192f', 48, 96, 35664, 72],
  ['SHAKE_256S', 11, 'SLH-DSA-SHAKE-256s', 64, 128, 29792, 96],
  ['SHAKE_256F', 12, 'SLH-DSA-SHAKE-256f', 64, 128, 49856, 96],
];
const parameterSets = parameterSetTable.map(([key, ...fields]) => {
  const set = new ParameterSet(internal, ...fields);
  Object.defineProperty(ParameterSet, key, { value: set, enumerable: true });
  return set;
});
/** SLH-DSA-SHA2-128s, the default everywhere a set is optional. */
Object.defineProperty(ParameterSet, 'DEFAULT', { value: ParameterSet.SHA2_128S });
Object.freeze(ParameterSet);

/** The hash function of HashSLH-DSA (FIPS 205 section 10.2). */
class PreHash {
  #id;
  #name;
  constructor(token, id, name) {
    if (token !== internal) throw new TypeError('PreHash: use one of the PreHash constants');
    this.#id = id;
    this.#name = name;
    Object.freeze(this);
  }
  /** "SHA2-256", "SHA3-512", "SHAKE-128" and so on. */
  get name() { return this.#name; }
  toString() { return this.#name; }
  toJSON() { return this.#name; }
  [inspectSymbol]() { return 'PreHash(' + this.#name + ')'; }
  static fromName(name) {
    if (typeof name !== 'string') throw new TypeError('PreHash.fromName: name must be a string');
    const hash = preHashes.find((candidate) => candidate.name === name);
    if (hash === undefined) throw new ArgumentError(Status.ERR_BAD_PARAM, 'unknown pre-hash function: ' + JSON.stringify(name));
    return hash;
  }
  static values() { return preHashes.slice(); }
  static idOf(hash) { return hash.#id; }
  static isPreHash(value) { return typeof value === 'object' && value !== null && #id in value; }
}

const preHashTable = [
  ['SHA2_256', 1, 'SHA2-256'], ['SHA2_384', 2, 'SHA2-384'], ['SHA2_512', 3, 'SHA2-512'],
  ['SHA2_224', 4, 'SHA2-224'], ['SHA2_512_224', 5, 'SHA2-512/224'], ['SHA2_512_256', 6, 'SHA2-512/256'],
  ['SHA3_224', 7, 'SHA3-224'], ['SHA3_256', 8, 'SHA3-256'], ['SHA3_384', 9, 'SHA3-384'],
  ['SHA3_512', 10, 'SHA3-512'], ['SHAKE_128', 11, 'SHAKE-128'], ['SHAKE_256', 12, 'SHAKE-256'],
];
const preHashes = preHashTable.map(([key, id, name]) => {
  const hash = new PreHash(internal, id, name);
  Object.defineProperty(PreHash, key, { value: hash, enumerable: true });
  return hash;
});
Object.freeze(PreHash);

// ------------------------------------------------------------ argument checks

function requireSet(value, what) {
  if (!ParameterSet.isParameterSet(value)) {
    throw new TypeError(what + ' must be a ParameterSet constant such as ParameterSet.SHA2_128S, not ' + describe(value));
  }
  return ParameterSet.idOf(value);
}

function requirePreHash(value) {
  if (!PreHash.isPreHash(value)) {
    throw new TypeError('preHash must be a PreHash constant such as PreHash.SHA2_256, not ' + describe(value));
  }
  return PreHash.idOf(value);
}

function requireBytes(value, what) {
  if (!(value instanceof Uint8Array)) {
    const hint = typeof value === 'string' ? ' (encode strings first, e.g. new TextEncoder().encode(text))' : '';
    throw new TypeError(what + ' must be a Uint8Array, not ' + describe(value) + hint);
  }
  return value;
}

const emptyBytes = new Uint8Array(0);

/** The one optional argument of signing and verification: { context }. */
function contextOf(options) {
  if (options === undefined) return emptyBytes;
  if (typeof options !== 'object' || options === null) throw new TypeError('options must be an object like { context }');
  for (const key of Object.keys(options)) {
    if (key !== 'context') throw new TypeError('unknown option ' + JSON.stringify(key) + ' (the only option is context)');
  }
  if (options.context === undefined) return emptyBytes;
  return requireBytes(options.context, 'context');
}

function signerOptions(options, cacheLayersDefault) {
  if (options === undefined) return { threads: 0, cacheLayers: cacheLayersDefault };
  if (typeof options !== 'object' || options === null) throw new TypeError('options must be an object like { threads, cacheLayers }');
  for (const key of Object.keys(options)) {
    if (key !== 'threads' && key !== 'cacheLayers') {
      throw new TypeError('unknown Signer option ' + JSON.stringify(key) + ' (options are threads and cacheLayers)');
    }
  }
  const threads = options.threads ?? 0;
  const cacheLayers = options.cacheLayers ?? cacheLayersDefault;
  if (!Number.isInteger(threads) || threads < 0 || threads > THREADS_MAX) {
    throw new RangeError('threads must be an integer from 0 (automatic) to ' + THREADS_MAX);
  }
  if (!Number.isInteger(cacheLayers) || cacheLayers < 0 || cacheLayers > CACHE_LAYERS_MAX) {
    throw new RangeError('cacheLayers must be 0, 1 or 2');
  }
  return { threads, cacheLayers };
}

function describe(value) {
  if (value === null) return 'null';
  if (typeof value === 'object') return value.constructor?.name ?? 'object';
  return typeof value;
}

function hex(bytes) {
  let text = '';
  for (const byte of bytes) text += byte.toString(16).padStart(2, '0');
  return text;
}

// ------------------------------------------------------------ the API over one backend

/** Builds the typed API over a backend. The result holds no mutable state
 * of its own; every key and signer holds its own. */
function createApi(backend, backendName) {
  checkBackend(backend);
  const cacheLayersDefault = backendName === 'wasm' ? CACHE_LAYERS_DEFAULT_WASM : CACHE_LAYERS_DEFAULT_NATIVE;

  function fail(status) {
    const message = backend.statusString(status);
    const Class = errorClass(status);
    return new Class(status, 'fastslhdsa: ' + message + ' (' + (statusNames.get(status) ?? status) + ')');
  }

  function check(status) {
    if (status !== Status.OK) throw fail(status);
  }

  /** verify's contract: OK is true, INVALID_SIGNATURE false, anything else throws. */
  function verdict(status) {
    if (status === Status.OK) return true;
    if (status === Status.ERR_INVALID_SIGNATURE) return false;
    throw fail(status);
  }

  // A secret key's bytes are wiped when the key object is collected. The
  // callback must never throw: it also runs while the runtime shuts down,
  // when calls into the addon fail, and Node 18 retries a throwing cleanup
  // callback forever at exit. Plain JavaScript fill is enough here: the bytes
  // stay reachable through the registry until the callback has run.
  const secretWiper = new FinalizationRegistry((bytes) => {
    try {
      bytes.fill(0);
    } catch {
      // Nothing else to do while the runtime shuts down.
    }
  });

  /** An SLH-DSA public key. */
  class PublicKey {
    #set;
    #bytes;
    constructor(token, set, bytes) {
      if (token !== internal) throw new TypeError('PublicKey: use PublicKey.fromBytes or keygen');
      this.#set = set;
      this.#bytes = bytes;
      Object.freeze(this);
    }
    /** A public key of set from its 2n encoded bytes (copied). */
    static fromBytes(set, bytes) {
      requireSet(set, 'set');
      requireBytes(bytes, 'bytes');
      if (bytes.length !== set.publicKeyBytes) {
        throw new ArgumentError(Status.ERR_BAD_LENGTH, 'fastslhdsa: ' + set.name + ' public key must be ' +
          set.publicKeyBytes + ' bytes, got ' + bytes.length + ' (ERR_BAD_LENGTH)');
      }
      return new PublicKey(internal, set, bytes.slice());
    }
    get parameterSet() { return this.#set; }
    /** A copy of the encoded key (PK.seed || PK.root). */
    toBytes() { return this.#bytes.slice(); }
    equals(other) {
      if (!(other instanceof PublicKey) || other.#set !== this.#set) return false;
      return this.#bytes.every((byte, index) => byte === other.#bytes[index]);
    }
    toString() { return 'PublicKey(' + this.#set.name + ', ' + hex(this.#bytes) + ')'; }
    toJSON() { return { parameterSet: this.#set.name, publicKey: hex(this.#bytes) }; }
    [inspectSymbol]() { return this.toString(); }
    static bytesOf(key) { return key.#bytes; }
    static is(value) { return typeof value === 'object' && value !== null && #bytes in value; }
  }

  /** An SLH-DSA secret key, validated against its PK.root. Its bytes never
   * appear in toString, JSON or inspection; exportBytes() is the one way
   * out. close() (or using) wipes it; so does garbage collection. */
  class SecretKey {
    #set;
    #bytes;
    #publicKey;
    #closed = false;
    constructor(token, set, bytes, publicKey) {
      if (token !== internal) throw new TypeError('SecretKey: use SecretKey.fromBytes or keygen');
      this.#set = set;
      this.#bytes = bytes;
      this.#publicKey = publicKey;
      secretWiper.register(this, bytes, this);
    }
    /** A secret key of set from its 4n encoded bytes (copied, then checked:
     * the library recomputes PK.root; InvalidKeyError if it differs). */
    static fromBytes(set, bytes) {
      const id = requireSet(set, 'set');
      requireBytes(bytes, 'bytes');
      const copy = bytes.slice();
      const publicKey = new Uint8Array(set.publicKeyBytes);
      const status = backend.publicKeyFromSecretKey(id, copy, publicKey);
      if (status !== Status.OK) {
        backend.zeroize(copy);
        throw fail(status);
      }
      return new SecretKey(internal, set, copy, new PublicKey(internal, set, publicKey));
    }
    get parameterSet() { return this.#set; }
    /** The matching public key. */
    get publicKey() { return this.#publicKey; }
    get closed() { return this.#closed; }
    /** A copy of the encoded secret key (SK.seed || SK.prf || PK.seed || PK.root).
     * The caller owns the copy and should wipe it (fill(0)) when done. */
    exportBytes() { return this.#live().slice(); }
    /** Wipes the key bytes; every later use throws ClosedError. Idempotent. */
    close() {
      if (this.#closed) return;
      this.#closed = true;
      backend.zeroize(this.#bytes);
      secretWiper.unregister(this);
    }
    /** Same as close(). */
    zeroize() { this.close(); }
    [disposeSymbol]() { this.close(); }
    toString() { return 'SecretKey(' + this.#set.name + ', <redacted>)'; }
    toJSON() { return { parameterSet: this.#set.name, secretKey: '<redacted>' }; }
    [inspectSymbol]() { return this.toString(); }
    #live() {
      if (this.#closed) throw new ClosedError(Status.ERR_BAD_HANDLE, 'fastslhdsa: this secret key was closed');
      return this.#bytes;
    }
    static bytesOf(key) { return key.#live(); }
    static is(value) { return typeof value === 'object' && value !== null && #bytes in value; }
  }

  /** An SLH-DSA signature. */
  class Signature {
    #bytes;
    constructor(token, bytes) {
      if (token !== internal) throw new TypeError('Signature: use Signature.fromBytes or sign');
      this.#bytes = bytes;
      Object.freeze(this);
    }
    /** A signature from received bytes (copied). Any length is accepted:
     * verify returns false for a signature of the wrong length. */
    static fromBytes(bytes) {
      requireBytes(bytes, 'bytes');
      return new Signature(internal, bytes.slice());
    }
    get length() { return this.#bytes.length; }
    /** A copy of the signature bytes. */
    toBytes() { return this.#bytes.slice(); }
    toString() { return 'Signature(' + this.#bytes.length + ' bytes)'; }
    [inspectSymbol]() { return this.toString(); }
    static bytesOf(signature) { return signature.#bytes; }
    static is(value) { return typeof value === 'object' && value !== null && #bytes in value; }
  }

  function requirePublicKey(value) {
    if (!PublicKey.is(value)) {
      const hint = SecretKey.is(value) ? ' (got a SecretKey: verify takes its .publicKey)' : '';
      throw new TypeError('publicKey must be a PublicKey, not ' + describe(value) + hint);
    }
    return value;
  }

  function requireSecretKey(value) {
    if (!SecretKey.is(value)) {
      throw new TypeError('secretKey must be a SecretKey (SecretKey.fromBytes(set, bytes)), not ' + describe(value));
    }
    return value;
  }

  function signatureBytesOf(value) {
    if (Signature.is(value)) return Signature.bytesOf(value);
    if (value instanceof Uint8Array) return value;
    throw new TypeError('signature must be a Signature or a Uint8Array, not ' + describe(value));
  }

  function keyPair(set, publicBytes, secretBytes) {
    const publicKey = new PublicKey(internal, set, publicBytes);
    return { publicKey, secretKey: new SecretKey(internal, set, secretBytes, publicKey) };
  }

  // ---------------------------------------------------------- keys

  /** A fresh key pair from OS randomness. */
  function keygen(set = ParameterSet.DEFAULT) {
    const id = requireSet(set, 'set');
    const publicBytes = new Uint8Array(set.publicKeyBytes);
    const secretBytes = new Uint8Array(set.secretKeyBytes);
    check(backend.keygen(id, publicBytes, secretBytes));
    return keyPair(set, publicBytes, secretBytes);
  }

  async function keygenAsync(set = ParameterSet.DEFAULT) {
    const id = requireSet(set, 'set');
    const publicBytes = new Uint8Array(set.publicKeyBytes);
    const secretBytes = new Uint8Array(set.secretKeyBytes);
    check(await backend.keygenAsync(id, publicBytes, secretBytes));
    return keyPair(set, publicBytes, secretBytes);
  }

  /** The key pair of seed = SK.seed || SK.prf || PK.seed (3n bytes). */
  function keygenFromSeed(set, seed) {
    const id = requireSet(set, 'set');
    requireBytes(seed, 'seed');
    const publicBytes = new Uint8Array(set.publicKeyBytes);
    const secretBytes = new Uint8Array(set.secretKeyBytes);
    check(backend.keygenFromSeed(id, seed, publicBytes, secretBytes));
    return keyPair(set, publicBytes, secretBytes);
  }

  // ---------------------------------------------------------- one-shot signing

  function signWith(mode, secretKey, message, preHash, options) {
    requireSecretKey(secretKey);
    requireBytes(message, 'message');
    const context = contextOf(options);
    const set = secretKey.parameterSet;
    const prehash = preHash === undefined ? PREHASH_PURE : requirePreHash(preHash);
    return { args: [ParameterSet.idOf(set), mode, prehash, SecretKey.bytesOf(secretKey), message, context], set };
  }

  function signNow(mode, secretKey, message, preHash, options) {
    const { args, set } = signWith(mode, secretKey, message, preHash, options);
    const signature = new Uint8Array(set.signatureBytes);
    check(backend.sign(...args, signature));
    return new Signature(internal, signature);
  }

  async function signLater(mode, secretKey, message, preHash, options) {
    const { args, set } = signWith(mode, secretKey, message, preHash, options);
    const signature = new Uint8Array(set.signatureBytes);
    check(await backend.signAsync(...args, signature));
    return new Signature(internal, signature);
  }

  /** Hedged SLH-DSA signature (fresh randomness each time, the FIPS 205 default). */
  const sign = (secretKey, message, options) => signNow(MODE_HEDGED, secretKey, message, undefined, options);
  /** Deterministic SLH-DSA signature: same key, message and context, same bytes. */
  const signDeterministic = (secretKey, message, options) =>
    signNow(MODE_DETERMINISTIC, secretKey, message, undefined, options);
  /** Hedged HashSLH-DSA signature: the library hashes message with preHash. */
  const signPrehash = (secretKey, message, preHash, options) =>
    signNow(MODE_HEDGED, secretKey, message, mustPreHash(preHash), options);
  const signPrehashDeterministic = (secretKey, message, preHash, options) =>
    signNow(MODE_DETERMINISTIC, secretKey, message, mustPreHash(preHash), options);
  const signAsync = (secretKey, message, options) => signLater(MODE_HEDGED, secretKey, message, undefined, options);
  const signDeterministicAsync = (secretKey, message, options) =>
    signLater(MODE_DETERMINISTIC, secretKey, message, undefined, options);
  const signPrehashAsync = (secretKey, message, preHash, options) =>
    signLater(MODE_HEDGED, secretKey, message, mustPreHash(preHash), options);
  const signPrehashDeterministicAsync = (secretKey, message, preHash, options) =>
    signLater(MODE_DETERMINISTIC, secretKey, message, mustPreHash(preHash), options);

  function mustPreHash(preHash) {
    requirePreHash(preHash);
    return preHash;
  }

  // ---------------------------------------------------------- verification

  // Verification is tens of microseconds, so its argument checks avoid
  // allocating: no argument arrays, one backend call.
  function verifyWith(asyncCall, publicKey, message, signature, preHash, options) {
    requirePublicKey(publicKey);
    requireBytes(message, 'message');
    const signatureBytes = signatureBytesOf(signature);
    const context = contextOf(options);
    const prehash = preHash === undefined ? PREHASH_PURE : requirePreHash(preHash);
    const call = asyncCall ? backend.verifyAsync : backend.verify;
    return call(ParameterSet.idOf(publicKey.parameterSet), prehash, PublicKey.bytesOf(publicKey), message, context, signatureBytes);
  }

  /** true for a valid signature, false for an invalid one (any length);
   * throws only for a bad argument such as a context over 255 bytes. */
  const verify = (publicKey, message, signature, options) =>
    verdict(verifyWith(false, publicKey, message, signature, undefined, options));
  const verifyPrehash = (publicKey, message, signature, preHash, options) =>
    verdict(verifyWith(false, publicKey, message, signature, mustPreHash(preHash), options));
  const verifyAsync = async (publicKey, message, signature, options) =>
    verdict(await verifyWith(true, publicKey, message, signature, undefined, options));
  const verifyPrehashAsync = async (publicKey, message, signature, preHash, options) =>
    verdict(await verifyWith(true, publicKey, message, signature, mustPreHash(preHash), options));

  // ---------------------------------------------------------- signer

  /** Repeated signing with one key: the key validated once, worker threads
   * and a verified cache of the top hypertree layers. One call at a time:
   * async calls queue in order; a sync call while one is pending throws
   * BusyError. close() (or using / await using) joins the threads and
   * zeroizes the signer memory; later calls throw ClosedError. */
  class Signer {
    #handle;
    #set;
    #publicKey;
    #pending = 0;
    #queue = Promise.resolve();
    #closed = false;

    constructor(secretKey, options, token, handle) {
      requireSecretKey(secretKey);
      const { threads, cacheLayers } = signerOptions(options, cacheLayersDefault);
      this.#set = secretKey.parameterSet;
      const id = ParameterSet.idOf(this.#set);
      if (token === internal) {
        this.#handle = handle;
      } else {
        this.#handle = Signer.#allocate(id, cacheLayers);
        this.#finishInit(backend.signerInit(this.#handle, id, SecretKey.bytesOf(secretKey), threads, cacheLayers));
      }
    }

    /** As new Signer(...), with the slow init (cache build) on the thread pool. */
    static async create(secretKey, options) {
      requireSecretKey(secretKey);
      const { threads, cacheLayers } = signerOptions(options, cacheLayersDefault);
      const id = ParameterSet.idOf(secretKey.parameterSet);
      const handle = Signer.#allocate(id, cacheLayers);
      const signer = new Signer(secretKey, options, internal, handle);
      signer.#pending += 1;
      try {
        signer.#finishInit(await backend.signerInitAsync(handle, id, SecretKey.bytesOf(secretKey), threads, cacheLayers));
      } finally {
        signer.#pending -= 1;
      }
      return signer;
    }

    static #allocate(id, cacheLayers) {
      const handle = backend.signerNew(id, cacheLayers);
      if (handle === null) throw fail(Status.ERR_BAD_PARAM);
      return handle;
    }

    #finishInit(status) {
      if (status !== Status.OK) {
        this.#closed = true;
        backend.signerDestroy(this.#handle);
        throw fail(status);
      }
      const publicBytes = new Uint8Array(this.#set.publicKeyBytes);
      check(backend.signerPublicKey(this.#handle, publicBytes));
      this.#publicKey = new PublicKey(internal, this.#set, publicBytes);
    }

    get parameterSet() { return this.#set; }
    get publicKey() { this.#live(); return this.#publicKey; }
    get closed() { return this.#closed; }

    sign(message, options) { return this.#signNow(MODE_HEDGED, message, undefined, options); }
    signDeterministic(message, options) { return this.#signNow(MODE_DETERMINISTIC, message, undefined, options); }
    signPrehash(message, preHash, options) { return this.#signNow(MODE_HEDGED, message, mustPreHash(preHash), options); }
    signPrehashDeterministic(message, preHash, options) {
      return this.#signNow(MODE_DETERMINISTIC, message, mustPreHash(preHash), options);
    }
    signAsync(message, options) { return this.#signLater(MODE_HEDGED, message, undefined, options); }
    signDeterministicAsync(message, options) { return this.#signLater(MODE_DETERMINISTIC, message, undefined, options); }
    signPrehashAsync(message, preHash, options) {
      return this.#signLater(MODE_HEDGED, message, mustPreHash(preHash), options);
    }
    signPrehashDeterministicAsync(message, preHash, options) {
      return this.#signLater(MODE_DETERMINISTIC, message, mustPreHash(preHash), options);
    }

    /** Joins the threads and zeroizes the signer. Idempotent. Throws
     * BusyError while an async call is pending (use await using, or
     * closeAsync, to wait for it). */
    close() {
      if (this.#closed) return;
      if (this.#pending !== 0) {
        throw new BusyError(Status.ERR_BUSY, 'fastslhdsa: the signer has an async call pending; await it or use closeAsync()');
      }
      check(backend.signerDestroy(this.#handle));
      this.#closed = true;
    }

    /** Waits for pending async calls, then closes. */
    async closeAsync() {
      while (this.#pending !== 0) await this.#queue.catch(() => {});
      this.close();
    }

    [disposeSymbol]() { this.close(); }
    [asyncDisposeSymbol]() { return this.closeAsync(); }
    toString() { return 'Signer(' + this.#set.name + (this.#closed ? ', closed)' : ')'); }
    toJSON() { return { parameterSet: this.#set.name, signer: '<redacted>' }; }
    [inspectSymbol]() { return this.toString(); }

    #live() {
      if (this.#closed) throw new ClosedError(Status.ERR_BAD_HANDLE, 'fastslhdsa: this signer was closed');
    }

    #prepare(mode, message, preHash, options) {
      this.#live();
      requireBytes(message, 'message');
      const context = contextOf(options);
      const prehash = preHash === undefined ? PREHASH_PURE : requirePreHash(preHash);
      return [this.#handle, mode, prehash, message, context, new Uint8Array(this.#set.signatureBytes)];
    }

    #signNow(mode, message, preHash, options) {
      const args = this.#prepare(mode, message, preHash, options);
      if (this.#pending !== 0) {
        throw new BusyError(Status.ERR_BUSY, 'fastslhdsa: the signer has an async call pending; await it first');
      }
      check(backend.signerSign(...args));
      return new Signature(internal, args[5]);
    }

    #signLater(mode, message, preHash, options) {
      let args;
      try {
        args = this.#prepare(mode, message, preHash, options);
      } catch (error) {
        return Promise.reject(error);
      }
      this.#pending += 1;
      const run = async () => {
        try {
          this.#live();
          check(await backend.signerSignAsync(...args));
          return new Signature(internal, args[5]);
        } finally {
          this.#pending -= 1;
        }
      };
      const result = this.#queue.then(run, run);
      this.#queue = result.catch(() => {});
      return result;
    }
  }

  const info = Object.freeze({
    backend: backendName,
    version: backend.version(),
    abiVersion: backend.abiVersion(),
    cpuVariant: backend.cpuVariant(),
  });

  return Object.freeze({
    ParameterSet, PreHash, PublicKey, SecretKey, Signature, Signer,
    keygen, keygenAsync, keygenFromSeed,
    sign, signDeterministic, signPrehash, signPrehashDeterministic,
    signAsync, signDeterministicAsync, signPrehashAsync, signPrehashDeterministicAsync,
    verify, verifyPrehash, verifyAsync, verifyPrehashAsync,
    FastSlhDsaError, ArgumentError, InvalidKeyError, FaultDetectedError, RandomUnavailableError,
    BusyError, ClosedError, AbiMismatchError, Status, info,
    CONTEXT_BYTES_MAX,
  });
}

/** Refuses a library of another ABI version, and one whose sizes differ
 * from the table above. */
function checkBackend(backend) {
  const status = backend.checkAbi(ABI_VERSION);
  if (status !== Status.OK) {
    throw new AbiMismatchError(Status.ERR_ABI_MISMATCH, 'fastslhdsa: the native library has ABI version ' +
      backend.abiVersion() + ' but this binding needs ABI version ' + ABI_VERSION + '; reinstall fastslhdsa');
  }
  for (const set of parameterSets) {
    const sizes = backend.paramInfo(ParameterSet.idOf(set));
    const expected = [set.name, set.publicKeyBytes, set.secretKeyBytes, set.signatureBytes, set.seedBytes];
    if (sizes === null || sizes.some((value, index) => value !== expected[index])) {
      throw new AbiMismatchError(Status.ERR_ABI_MISMATCH, 'fastslhdsa: the library disagrees on ' + set.name + ' sizes');
    }
  }
}

export { createApi, ABI_VERSION };
