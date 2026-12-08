// C ABI tests of the wasm32 module under node: the JavaScript wrapper side of
// docs/ABI.md (heap from fastslhdsa_wasm_heap_base, random_fill import).
// Usage: node tests/ffi/wasm_test.mjs <fastslhdsa.wasm> <kat file>
import { readFileSync } from "node:fs";
import { webcrypto } from "node:crypto";

const [wasmPath, katPath] = process.argv.slice(2);
let randomFails = false;
const imports = {
  fastslhdsa: {
    random_fill(ptr, len) {
      if (randomFails) return 1;
      const view = new Uint8Array(instance.exports.memory.buffer, ptr, len);
      for (let offset = 0; offset < len; offset += 65536) {
        webcrypto.getRandomValues(view.subarray(offset, Math.min(len, offset + 65536)));
      }
      return 0;
    },
  },
};
const { instance } = await WebAssembly.instantiate(readFileSync(wasmPath), imports);
const ffi = instance.exports;
const OK = 0, INVALID = -1, BAD_PARAM = -2, BAD_LENGTH = -3, NULL_POINTER = -4, RANDOM_UNAVAILABLE = -9, BAD_THREAD_COUNT = -15, BAD_HANDLE = -13;

let failures = 0, checks = 0;
function check(condition, what) {
  checks++;
  if (!condition) {
    failures++;
    console.error("check failed: " + what);
  }
}
function status(expected, got, what) {
  check(got === expected, what + " returned " + got + " expected " + expected);
}

// A bump allocator over linear memory above the module's heap base.
const heapBase = ffi.fastslhdsa_wasm_heap_base();
let top = heapBase;
function alloc(len) {
  const ptr = (top + 15) & ~15;
  top = ptr + len;
  const needed = top - ffi.memory.buffer.byteLength;
  if (needed > 0) ffi.memory.grow(Math.ceil(needed / 65536));
  return ptr;
}
function reset() { top = heapBase; }
const bytes = (ptr, len) => new Uint8Array(ffi.memory.buffer, ptr, len);
function put(data) {
  const ptr = alloc(Math.max(1, data.length));
  bytes(ptr, data.length).set(data);
  return [ptr, data.length];
}
const hex = (text) => (text === "-" ? new Uint8Array(0) : Uint8Array.from(text.match(/../g).map((pair) => parseInt(pair, 16))));
const equal = (a, b) => a.length === b.length && a.every((value, index) => value === b[index]);
const cstring = (ptr) => { const view = new Uint8Array(ffi.memory.buffer); let end = ptr; while (view[end]) end++; return new TextDecoder().decode(view.subarray(ptr, end)); };

check(ffi.fastslhdsa_check_abi(1) === OK, "abi");
check(cstring(ffi.fastslhdsa_cpu_variant()) === "portable", "variant");
check(cstring(ffi.fastslhdsa_param_name(1)) === "SLH-DSA-SHA2-128s", "name");
const sizes = { pk: (p) => ffi.fastslhdsa_public_key_bytes(p), sk: (p) => ffi.fastslhdsa_secret_key_bytes(p), sig: (p) => ffi.fastslhdsa_signature_bytes(p) };
const prehashes = ["SHA2-256", "SHA2-384", "SHA2-512", "SHA2-224", "SHA2-512/224", "SHA2-512/256", "SHA3-224", "SHA3-256", "SHA3-384", "SHA3-512", "SHAKE-128", "SHAKE-256"];
const prehashOf = (name) => (name === "pure" ? 0 : prehashes.indexOf(name) + 1);
const paramOf = (name) => { const [ptr, len] = put(new TextEncoder().encode(name)); return ffi.fastslhdsa_param_from_name(ptr, len); };

// kind: "det" or "hedged", with "_unh" for the *_unhardened functions.
function sign(kind, param, prehash, skPtr, msg, ctx, signer) {
  const sigLen = sizes.sig(param);
  const sig = alloc(sigLen), lenPtr = alloc(4);
  const [m, ml] = put(msg), [c, cl] = put(ctx);
  const name = "fastslhdsa_" + (signer !== undefined ? "signer_" : "") + "sign" + (prehash === 0 ? "" : "_prehash") +
    (kind.startsWith("det") ? "_deterministic" : "") + (kind.endsWith("_unh") ? "_unhardened" : "");
  const head = signer !== undefined ? [signer] : [param];
  const middle = signer !== undefined ? [] : [skPtr, sizes.sk(param)];
  const args = [...head, ...(prehash === 0 ? [] : [prehash]), ...middle, m, ml, c, cl, sig, sigLen, lenPtr];
  const got = ffi[name](...args);
  return [got, bytes(sig, sigLen).slice(), new Uint32Array(ffi.memory.buffer, lenPtr, 1)[0]];
}
function verify(param, prehash, pk, msg, ctx, sig) {
  const [p, pl] = put(pk), [m, ml] = put(msg), [c, cl] = put(ctx), [s, sl] = put(sig);
  return prehash === 0 ? ffi.fastslhdsa_verify(param, p, pl, m, ml, c, cl, s, sl) : ffi.fastslhdsa_verify_prehash(param, prehash, p, pl, m, ml, c, cl, s, sl);
}

// ACVP vectors: every keyGen case, SHA2-128s signature cases.
const counts = { keygen: 0, siggen: 0, sigver: 0 };
for (const line of readFileSync(katPath, "utf8").split("\n")) {
  if (!line) continue;
  const fields = line.split(" ");
  const param = paramOf(fields[1]);
  reset();
  if (fields[0] === "keygen") {
    const [seed, seedLen] = put(hex(fields[2]));
    const pk = alloc(sizes.pk(param)), sk = alloc(sizes.sk(param));
    status(OK, ffi.fastslhdsa_keygen_from_seed(param, seed, seedLen, pk, sizes.pk(param), sk, sizes.sk(param)), "keygen_from_seed");
    check(equal(bytes(sk, sizes.sk(param)), hex(fields[3])) && equal(bytes(pk, sizes.pk(param)), hex(fields[4])), "keygen kat");
    counts.keygen++;
  } else if (fields[0] === "siggen" && param === 1) {
    const [sk] = put(hex(fields[3]));
    const [got, sig] = sign("det", param, prehashOf(fields[2]), sk, hex(fields[4]), hex(fields[5]));
    status(OK, got, "siggen");
    check(equal(sig, hex(fields[6])), "siggen kat");
    const [gotUnhardened, sigUnhardened] = sign("det_unh", param, prehashOf(fields[2]), sk, hex(fields[4]), hex(fields[5]));
    status(OK, gotUnhardened, "siggen unhardened");
    check(equal(sigUnhardened, hex(fields[6])), "siggen unhardened kat");
    counts.siggen++;
  } else if (fields[0] === "sigver" && param === 1) {
    status(fields[7] === "1" ? OK : INVALID, verify(param, prehashOf(fields[2]), hex(fields[3]), hex(fields[4]), hex(fields[5]), hex(fields[6])), "sigver");
    counts.sigver++;
  }
}
check(counts.keygen > 0 && counts.siggen > 0 && counts.sigver > 0, "kat counts");

// Round trips on the fast sets and SHA2-128s; signer handle on one thread.
for (const param of [1, 2, 4, 6, 8, 10, 12]) {
  reset();
  const pk = alloc(sizes.pk(param)), sk = alloc(sizes.sk(param));
  status(OK, ffi.fastslhdsa_keygen(param, pk, sizes.pk(param), sk, sizes.sk(param)), "keygen");
  const pkBytes = bytes(pk, sizes.pk(param)).slice();
  const msg = new TextEncoder().encode("wasm message"), ctx = new TextEncoder().encode("ctx");
  const [s1, sig1, len1] = sign("hedged", param, 0, sk, msg, ctx);
  const [s2, sig2] = sign("hedged", param, 0, sk, msg, ctx);
  status(OK, s1, "sign"); status(OK, s2, "sign");
  check(len1 === sizes.sig(param) && !equal(sig1, sig2), "hedged signatures differ");
  status(OK, verify(param, 0, pkBytes, msg, ctx, sig1), "verify");
  status(OK, verify(param, 0, pkBytes, msg, ctx, sig2), "verify");
  sig1[10] ^= 1;
  status(INVALID, verify(param, 0, pkBytes, msg, ctx, sig1), "verify tampered");
  const [, det] = sign("det", param, 0, sk, msg, ctx);
  const signerSize = ffi.fastslhdsa_signer_size(param, 1);
  const signer = alloc(signerSize) + 1;
  status(BAD_THREAD_COUNT, ffi.fastslhdsa_signer_init(signer, signerSize, param, sk, sizes.sk(param), 2, 1), "threads on wasm");
  status(OK, ffi.fastslhdsa_signer_init(signer, signerSize, param, sk, sizes.sk(param), 0, 1), "signer init");
  const [s3, detSigner] = sign("det", param, 0, 0, msg, ctx, signer);
  status(OK, s3, "signer sign");
  check(equal(det, detSigner), "signer deterministic equals one-shot");
  const [s5, detUnhardened] = sign("det_unh", param, 0, sk, msg, ctx);
  const [s6, detSignerUnhardened] = sign("det_unh", param, 0, 0, msg, ctx, signer);
  status(OK, s5, "sign unhardened"); status(OK, s6, "signer sign unhardened");
  check(equal(det, detUnhardened) && equal(det, detSignerUnhardened), "unhardened equals hardened");
  const [s7, hedgedUnhardened] = sign("hedged_unh", param, 3, 0, msg, ctx, signer);
  status(OK, s7, "signer prehash unhardened");
  status(OK, verify(param, 3, pkBytes, msg, ctx, hedgedUnhardened), "verify prehash unhardened");
  const [s4, pre] = sign("hedged", param, 3, 0, msg, ctx, signer);
  status(OK, s4, "signer prehash");
  status(OK, verify(param, 3, pkBytes, msg, ctx, pre), "verify prehash");
  status(OK, ffi.fastslhdsa_signer_destroy(signer), "destroy");
  status(BAD_HANDLE, ffi.fastslhdsa_signer_destroy(signer), "destroy twice");
}

// Errors, and randomness failing closed.
reset();
{
  const pk = alloc(32), sk = alloc(64), sig = alloc(17088), lenPtr = alloc(4);
  status(BAD_PARAM, ffi.fastslhdsa_keygen(0, pk, 32, sk, 64), "bad param");
  status(BAD_LENGTH, ffi.fastslhdsa_keygen(2, pk, 31, sk, 64), "bad length");
  status(NULL_POINTER, ffi.fastslhdsa_keygen(2, 0, 32, sk, 64), "null");
  status(OK, ffi.fastslhdsa_keygen(2, pk, 32, sk, 64), "keygen");
  randomFails = true;
  bytes(pk, 32).fill(0xa5);
  status(RANDOM_UNAVAILABLE, ffi.fastslhdsa_keygen(2, pk, 32, sk, 64), "keygen without randomness");
  check(bytes(pk, 32).every((byte) => byte === 0) && bytes(sk, 64).every((byte) => byte === 0), "outputs zeroed");
  status(OK, ffi.fastslhdsa_keygen_from_seed(2, alloc(48), 48, pk, 32, sk, 64), "seeded keygen needs no randomness");
  bytes(sig, 17088).fill(0xa5);
  status(RANDOM_UNAVAILABLE, ffi.fastslhdsa_sign(2, sk, 64, 0, 0, 0, 0, sig, 17088, lenPtr), "hedged sign without randomness");
  check(bytes(sig, 17088).every((byte) => byte === 0), "signature zeroed");
  status(OK, ffi.fastslhdsa_sign_deterministic(2, sk, 64, 0, 0, 0, 0, sig, 17088, lenPtr), "deterministic sign needs no randomness");
  randomFails = false;
}

console.log("wasm: kat " + JSON.stringify(counts) + ", " + checks + " checks, " + failures + " failed");
process.exit(failures === 0 ? 0 : 1);
