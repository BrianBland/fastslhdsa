// The WebAssembly backend: the same functions as the Node-API addon over
// fastslhdsa.wasm. Every call copies its inputs into linear memory, calls the
// library, copies the outputs out and wipes everything it used.

const WASM_PAGE_BYTES = 65536;
const ALIGN_BYTES = 16;
const RANDOM_FILL_BYTES_MAX = 65536;
const SIZE_BYTES = 4;
const MODE_HEDGED = 0;
const PREHASH_PURE = 0;
const STATUS_OK = 0;
const STATUS_BAD_HANDLE = -13;
const STATUS_BINDING_INVARIANT = -1000;

async function wasmBytes(url) {
  if (url.protocol === 'file:') {
    const fs = await import('node:fs/promises');
    return fs.readFile(url);
  }
  const response = await fetch(url);
  if (!response.ok) throw new Error('fastslhdsa: cannot fetch ' + url + ': HTTP ' + response.status);
  return new Uint8Array(await response.arrayBuffer());
}

async function randomSource() {
  if (globalThis.crypto?.getRandomValues) return globalThis.crypto;
  // Node 18 has Web Crypto only as a module export.
  const nodeCrypto = await import('node:crypto');
  return nodeCrypto.webcrypto;
}

/** First-fit allocator over linear memory above the module's heap base. */
class Heap {
  #memory;
  #base;
  #blocks = [];
  constructor(memory, base) {
    this.#memory = memory;
    this.#base = alignUp(base);
  }
  alloc(length) {
    const size = alignUp(Math.max(length, 1));
    let cursor = this.#base;
    for (let index = 0; index < this.#blocks.length; index += 1) {
      const block = this.#blocks[index];
      if (block.ptr - cursor >= size) {
        this.#blocks.splice(index, 0, { ptr: cursor, size });
        return cursor;
      }
      cursor = block.ptr + block.size;
    }
    this.#ensure(cursor + size);
    this.#blocks.push({ ptr: cursor, size });
    return cursor;
  }
  free(ptr) {
    const index = this.#blocks.findIndex((block) => block.ptr === ptr);
    if (index < 0) throw new Error('fastslhdsa wasm: free of an unknown block');
    this.#blocks.splice(index, 1);
  }
  #ensure(end) {
    const have = this.#memory.buffer.byteLength;
    if (end > have) this.#memory.grow(Math.ceil((end - have) / WASM_PAGE_BYTES));
  }
}

function alignUp(value) {
  return Math.ceil(value / ALIGN_BYTES) * ALIGN_BYTES;
}

async function instantiate(url) {
  const random = await randomSource();
  let memory = null;
  const imports = {
    fastslhdsa: {
      random_fill(ptr, len) {
        try {
          const view = new Uint8Array(memory.buffer, ptr, len);
          for (let offset = 0; offset < len; offset += RANDOM_FILL_BYTES_MAX) {
            random.getRandomValues(view.subarray(offset, Math.min(offset + RANDOM_FILL_BYTES_MAX, len)));
          }
          return 0;
        } catch {
          return 1;
        }
      },
    },
  };
  const { instance } = await WebAssembly.instantiate(await wasmBytes(url), imports);
  const lib = instance.exports;
  memory = lib.memory;
  return makeBackend(lib, new Heap(memory, lib.fastslhdsa_wasm_heap_base()));
}

function makeBackend(lib, heap) {
  const memory = lib.memory;
  const bytes = () => new Uint8Array(memory.buffer);
  const decoder = new TextDecoder();

  function cString(ptr) {
    const view = bytes();
    let end = ptr;
    while (view[end] !== 0) end += 1;
    return decoder.decode(view.subarray(ptr, end));
  }

  // Runs body(ptrs...) with each Uint8Array of arrays copied into linear
  // memory, copies back the ones listed in outputs, wipes and frees all.
  function call(arrays, outputs, body) {
    const ptrs = arrays.map((array) => heap.alloc(array.length));
    try {
      const view = bytes();
      arrays.forEach((array, index) => view.set(array, ptrs[index]));
      const status = body(...ptrs.map((ptr, index) => [ptr, arrays[index].length]));
      const after = bytes();
      for (const index of outputs) arrays[index].set(after.subarray(ptrs[index], ptrs[index] + arrays[index].length));
      return status;
    } finally {
      const view = bytes();
      ptrs.forEach((ptr, index) => {
        view.fill(0, ptr, ptr + arrays[index].length);
        heap.free(ptr);
      });
    }
  }

  // A pointer to a size_t (32-bit on wasm32) for *sig_len_out.
  function withLength(expected, body) {
    const ptr = heap.alloc(SIZE_BYTES);
    try {
      const status = body(ptr);
      const written = new DataView(memory.buffer).getUint32(ptr, true);
      if (status === STATUS_OK && written !== expected) return STATUS_BINDING_INVARIANT;
      return status;
    } finally {
      heap.free(ptr);
    }
  }

  const signers = new WeakMap();
  // Never throws (see secretWiper in core.mjs): a failed destroy leaks the
  // block rather than freeing memory a signer still uses.
  const signerWiper = new FinalizationRegistry((state) => {
    try {
      if (!state.destroyed && lib.fastslhdsa_signer_destroy(state.ptr) !== STATUS_OK) return;
      state.destroyed = true;
      heap.free(state.ptr);
    } catch {
      // Nothing else to do while the runtime shuts down.
    }
  });

  function stateOf(handle) {
    const state = signers.get(handle);
    if (state === undefined) throw new TypeError('fastslhdsa wasm: expected a signer handle');
    return state;
  }

  function signOneShot(param, mode, prehash, sk, msg, ctx, sig) {
    return call([sk, msg, ctx, sig], [3], ([skp, skl], [mp, ml], [cp, cl], [sp, sl]) => withLength(sl, (lenp) => {
      if (prehash === PREHASH_PURE) {
        return mode === MODE_HEDGED
          ? lib.fastslhdsa_sign(param, skp, skl, mp, ml, cp, cl, sp, sl, lenp)
          : lib.fastslhdsa_sign_deterministic(param, skp, skl, mp, ml, cp, cl, sp, sl, lenp);
      }
      return mode === MODE_HEDGED
        ? lib.fastslhdsa_sign_prehash(param, prehash, skp, skl, mp, ml, cp, cl, sp, sl, lenp)
        : lib.fastslhdsa_sign_prehash_deterministic(param, prehash, skp, skl, mp, ml, cp, cl, sp, sl, lenp);
    }));
  }

  function verifyOneShot(param, prehash, pk, msg, ctx, sig) {
    return call([pk, msg, ctx, sig], [], ([pp, pl], [mp, ml], [cp, cl], [sp, sl]) => prehash === PREHASH_PURE
      ? lib.fastslhdsa_verify(param, pp, pl, mp, ml, cp, cl, sp, sl)
      : lib.fastslhdsa_verify_prehash(param, prehash, pp, pl, mp, ml, cp, cl, sp, sl));
  }

  function keygen(param, pk, sk) {
    return call([pk, sk], [0, 1], ([pp, pl], [sp, sl]) => lib.fastslhdsa_keygen(param, pp, pl, sp, sl));
  }

  function signerInit(handle, param, sk, threads, layers) {
    const state = stateOf(handle);
    if (state.destroyed) return STATUS_BAD_HANDLE;
    return call([sk], [], ([sp, sl]) => lib.fastslhdsa_signer_init(state.ptr, state.len, param, sp, sl, threads, layers));
  }

  function signerSign(handle, mode, prehash, msg, ctx, sig) {
    const state = stateOf(handle);
    if (state.destroyed) return STATUS_BAD_HANDLE;
    const s = state.ptr;
    return call([msg, ctx, sig], [2], ([mp, ml], [cp, cl], [sp, sl]) => withLength(sl, (lenp) => {
      if (prehash === PREHASH_PURE) {
        return mode === MODE_HEDGED
          ? lib.fastslhdsa_signer_sign(s, mp, ml, cp, cl, sp, sl, lenp)
          : lib.fastslhdsa_signer_sign_deterministic(s, mp, ml, cp, cl, sp, sl, lenp);
      }
      return mode === MODE_HEDGED
        ? lib.fastslhdsa_signer_sign_prehash(s, prehash, mp, ml, cp, cl, sp, sl, lenp)
        : lib.fastslhdsa_signer_sign_prehash_deterministic(s, prehash, mp, ml, cp, cl, sp, sl, lenp);
    }));
  }

  const later = (fn) => async (...args) => fn(...args);

  return {
    abiVersion: () => lib.fastslhdsa_abi_version(),
    checkAbi: (expected) => lib.fastslhdsa_check_abi(expected),
    version: () => cString(lib.fastslhdsa_version()),
    cpuVariant: () => cString(lib.fastslhdsa_cpu_variant()),
    statusString: (status) => cString(lib.fastslhdsa_status_string(status)),
    paramInfo(param) {
      const name = lib.fastslhdsa_param_name(param);
      if (name === 0) return null;
      return [cString(name), lib.fastslhdsa_public_key_bytes(param), lib.fastslhdsa_secret_key_bytes(param),
        lib.fastslhdsa_signature_bytes(param), lib.fastslhdsa_seed_bytes(param)];
    },
    signerSize: (param, layers) => lib.fastslhdsa_signer_size(param, layers),
    zeroize: (array) => array.fill(0),
    keygen,
    keygenAsync: later(keygen),
    keygenFromSeed: (param, seed, pk, sk) => call([seed, pk, sk], [1, 2], ([dp, dl], [pp, pl], [sp, sl]) =>
      lib.fastslhdsa_keygen_from_seed(param, dp, dl, pp, pl, sp, sl)),
    publicKeyFromSecretKey: (param, sk, pk) => call([sk, pk], [1], ([sp, sl], [pp, pl]) =>
      lib.fastslhdsa_public_key_from_secret_key(param, sp, sl, pp, pl)),
    sign: signOneShot,
    signAsync: later(signOneShot),
    verify: verifyOneShot,
    verifyAsync: later(verifyOneShot),
    signerNew(param, layers) {
      const len = lib.fastslhdsa_signer_size(param, layers);
      if (len === 0) return null;
      const ptr = heap.alloc(len);
      bytes().fill(0, ptr, ptr + len);
      const handle = Object.freeze({});
      const state = { ptr, len, destroyed: false };
      signers.set(handle, state);
      signerWiper.register(handle, state, handle);
      return handle;
    },
    signerInit,
    signerInitAsync: later(signerInit),
    signerSign,
    signerSignAsync: later(signerSign),
    signerPublicKey(handle, pk) {
      const state = stateOf(handle);
      if (state.destroyed) return STATUS_BAD_HANDLE;
      return call([pk], [0], ([pp, pl]) => lib.fastslhdsa_signer_public_key(state.ptr, pp, pl));
    },
    signerDestroy(handle) {
      const state = stateOf(handle);
      if (state.destroyed) return STATUS_OK;
      const status = lib.fastslhdsa_signer_destroy(state.ptr);
      if (status !== STATUS_OK) return status;
      state.destroyed = true;
      signerWiper.unregister(handle);
      heap.free(state.ptr);
      return status;
    },
  };
}

export { instantiate };
