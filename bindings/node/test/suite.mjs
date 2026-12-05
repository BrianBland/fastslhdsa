// The test suite of the binding, run against one backend (native addon or
// WebAssembly). Imports the package by name, so the same files test the
// source tree and an installed package.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync, existsSync } from 'node:fs';
import { inspect } from 'node:util';
import { execFileSync } from 'node:child_process';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const here = path.dirname(fileURLToPath(import.meta.url));
/** vectors/ of the repository: FASTSLHDSA_VECTORS, else relative to the source tree. */
export const vectorsDir = process.env.FASTSLHDSA_VECTORS ?? path.join(here, '..', '..', '..', 'vectors');
/** Every case of every set with FASTSLHDSA_KAT=full; else all of SHA2-128s and a few of the others. */
const fullKat = process.env.FASTSLHDSA_KAT === 'full';
/** Cases per group of the sampled sets: portable wasm signs about 30x slower. */
const sampleCases = (backend) => (backend === 'wasm' ? 1 : 2);

export const fromHex = (text) => Uint8Array.from(text.match(/../g) ?? [], (byte) => parseInt(byte, 16));
export const toHex = (bytes) => Array.from(bytes, (byte) => byte.toString(16).padStart(2, '0')).join('').toUpperCase();
const encode = (text) => new TextEncoder().encode(text);

function acvp(mode, setName) {
  const file = path.join(vectorsDir, 'acvp', mode, setName + '.json');
  if (!existsSync(file)) throw new Error('missing ACVP vectors ' + file + ' (set FASTSLHDSA_VECTORS to the repo vectors/ dir)');
  return JSON.parse(readFileSync(file, 'utf8'));
}

function casesOf(backend, setName, tests) {
  return fullKat || setName === 'SLH-DSA-SHA2-128s' ? tests : tests.slice(0, sampleCases(backend));
}

/** A formal sigVer signature: the referenced signature with signatureEdit applied. */
function editSignature(signature, edit) {
  assert.ok(signature !== undefined, 'sigVer refers to a missing sigGen case');
  switch (edit.op) {
    case 'none': return signature.slice();
    case 'xor01': {
      const edited = signature.slice();
      edited[edit.index] ^= 0x01;
      return edited;
    }
    case 'truncate': return signature.slice(0, edit.index);
    case 'append00': {
      assert.equal(edit.index, signature.length);
      const edited = new Uint8Array(signature.length + 1);
      edited.set(signature);
      return edited;
    }
    default: throw new Error('unknown signatureEdit ' + JSON.stringify(edit));
  }
}

export function runSuite(api, label) {
  const { ParameterSet, PreHash, PublicKey, SecretKey, Signature, Signer } = api;
  const set = ParameterSet.SHA2_128S;
  const message = encode('fastslhdsa binding test message');
  const context = encode('ctx');
  const pair = api.keygenFromSeed(set, Uint8Array.from({ length: set.seedBytes }, (_, index) => index));
  // Thread count the backend can run.
  const threads = api.info.backend === 'wasm' ? 1 : 4;

  test(label + ': ACVP keyGen, every parameter set', () => {
    for (const parameterSet of ParameterSet.values()) {
      for (const group of acvp('keyGen', parameterSet.name).testGroups) {
        for (const vector of group.tests) {
          const seed = fromHex(vector.skSeed + vector.skPrf + vector.pkSeed);
          const { publicKey, secretKey } = api.keygenFromSeed(parameterSet, seed);
          assert.equal(toHex(publicKey.toBytes()), vector.pk, parameterSet.name + ' tc ' + vector.tcId);
          assert.equal(toHex(secretKey.exportBytes()), vector.sk, parameterSet.name + ' tc ' + vector.tcId);
        }
      }
    }
  });

  // External-interface deterministic groups: the ones the ABI can reproduce
  // (hedged groups need the injected randomness; internal ones are not exposed).
  function sigGenCases(parameterSet) {
    const cases = [];
    for (const group of acvp('sigGen', parameterSet.name).testGroups) {
      if (!group.deterministic || group.signatureInterface !== 'external') continue;
      for (const vector of casesOf(api.info.backend, parameterSet.name, group.tests)) cases.push({ group, vector });
    }
    return cases;
  }

  function signVector(signer, secretKey, group, vector) {
    const msg = fromHex(vector.message);
    const options = { context: fromHex(vector.context ?? '') };
    if (group.preHash === 'preHash') {
      const preHash = PreHash.fromName(vector.hashAlg);
      return signer === null ? api.signPrehashDeterministic(secretKey, msg, preHash, options)
        : signer.signPrehashDeterministic(msg, preHash, options);
    }
    return signer === null ? api.signDeterministic(secretKey, msg, options) : signer.signDeterministic(msg, options);
  }

  test(label + ': ACVP sigGen deterministic (pure and pre-hash), one-shot', () => {
    for (const parameterSet of ParameterSet.values()) {
      const cases = sigGenCases(parameterSet);
      assert.ok(cases.length > 0, parameterSet.name);
      for (const { group, vector } of cases) {
        const secretKey = SecretKey.fromBytes(parameterSet, fromHex(vector.sk));
        const signature = signVector(null, secretKey, group, vector);
        secretKey.close();
        assert.equal(toHex(signature.toBytes()), vector.signature, parameterSet.name + ' tc ' + vector.tcId);
      }
    }
  });

  // The 2-layer cache takes minutes to build in portable wasm; 1 there.
  const cacheLayersMax = api.info.backend === 'wasm' ? 1 : 2;

  test(label + ': ACVP sigGen deterministic through a cached Signer (SHA2-128s)', () => {
    for (const { group, vector } of sigGenCases(set)) {
      const secretKey = SecretKey.fromBytes(set, fromHex(vector.sk));
      const signer = new Signer(secretKey, { threads, cacheLayers: cacheLayersMax });
      secretKey.close();
      assert.equal(toHex(signVector(signer, null, group, vector).toBytes()), vector.signature, 'tc ' + vector.tcId);
      signer.close();
    }
  });

  test(label + ': ACVP sigVer (pure and pre-hash)', () => {
    for (const parameterSet of ParameterSet.values()) {
      let checked = 0;
      for (const group of acvp('sigVer', parameterSet.name).testGroups) {
        if (group.signatureInterface !== 'external') continue;
        for (const vector of casesOf(api.info.backend, parameterSet.name, group.tests)) {
          const publicKey = PublicKey.fromBytes(parameterSet, fromHex(vector.pk));
          const msg = fromHex(vector.message);
          const signature = fromHex(vector.signature);
          const options = { context: fromHex(vector.context ?? '') };
          const result = group.preHash === 'preHash'
            ? api.verifyPrehash(publicKey, msg, signature, PreHash.fromName(vector.hashAlg), options)
            : api.verify(publicKey, msg, Signature.fromBytes(signature), options);
          assert.equal(result, vector.testPassed, parameterSet.name + ' tc ' + vector.tcId + ': ' + vector.reason);
          checked += 1;
        }
      }
      assert.ok(checked > 0, parameterSet.name);
    }
  });

  // vectors/formal: conformance cases from the Lean executable specification
  // (format in vectors/formal/README.md). Internal-interface cases are not
  // reachable through the ABI; hedged cases can only be checked by verifying.
  const formalDir = path.join(vectorsDir, 'formal');
  test(label + ': formal specification vectors, every parameter set', { skip: existsSync(formalDir) ? false : 'no ' + formalDir }, () => {
    for (const parameterSet of ParameterSet.values()) {
      const file = path.join(formalDir, parameterSet.name + '.json');
      const vectors = JSON.parse(readFileSync(file, 'utf8'));
      assert.equal(vectors.parameterSet, parameterSet.name);
      for (const key of vectors.keyGen) {
        const { publicKey, secretKey } = api.keygenFromSeed(parameterSet, fromHex(key.skSeed + key.skPrf + key.pkSeed));
        assert.equal(toHex(publicKey.toBytes()), key.pk.toUpperCase(), parameterSet.name + ' keyGen ' + key.tcId);
        assert.equal(toHex(secretKey.exportBytes()), key.sk.toUpperCase(), parameterSet.name + ' keyGen ' + key.tcId);
      }
      const key = vectors.keyGen[0];
      const secretKey = SecretKey.fromBytes(parameterSet, fromHex(key.sk));
      const publicKey = PublicKey.fromBytes(parameterSet, fromHex(key.pk));
      const signatures = new Map();
      for (const vector of vectors.sigGen) {
        if (vector.interface === 'internal') continue;
        const where = parameterSet.name + ' sigGen ' + vector.tcId;
        const msg = fromHex(vector.message);
        const options = { context: fromHex(vector.context) };
        const preHash = vector.interface === 'prehash' ? PreHash.fromName(vector.preHash) : undefined;
        if (vector.error !== undefined) {
          assert.equal(vector.error, 'context_too_long', where);
          assert.throws(() => api.sign(secretKey, msg, options), (error) => error.code === 'ERR_CONTEXT_TOO_LONG', where);
          continue;
        }
        const expected = fromHex(vector.signature);
        signatures.set(vector.tcId, expected);
        if (vector.randomness === null) {
          const signature = preHash === undefined ? api.signDeterministic(secretKey, msg, options)
            : api.signPrehashDeterministic(secretKey, msg, preHash, options);
          assert.equal(toHex(signature.toBytes()), toHex(expected), where);
        }
        const verified = preHash === undefined ? api.verify(publicKey, msg, expected, options)
          : api.verifyPrehash(publicKey, msg, expected, preHash, options);
        assert.equal(verified, true, where);
      }
      for (const vector of vectors.sigVer) {
        if (vector.interface === 'internal') continue;
        const where = parameterSet.name + ' sigVer ' + vector.tcId + ' (' + vector.reason + ')';
        const signature = editSignature(signatures.get(vector.sigId), vector.signatureEdit);
        const pk = PublicKey.fromBytes(parameterSet, fromHex(vector.pk));
        const msg = fromHex(vector.message);
        const options = { context: fromHex(vector.context) };
        const run = () => vector.interface === 'prehash'
          ? api.verifyPrehash(pk, msg, signature, PreHash.fromName(vector.preHash), options)
          : api.verify(pk, msg, signature, options);
        if (options.context.length > api.CONTEXT_BYTES_MAX) {
          // A context over 255 bytes is a programmer error: it throws instead of returning false.
          assert.equal(vector.valid, false, where);
          assert.throws(run, (error) => error.code === 'ERR_CONTEXT_TOO_LONG', where);
          continue;
        }
        assert.equal(run(), vector.valid, where);
      }
      secretKey.close();
    }
  });

  test(label + ': round trip on all 12 parameter sets', async () => {
    for (const parameterSet of ParameterSet.values()) {
      const { publicKey, secretKey } = api.keygen(parameterSet);
      assert.equal(publicKey.parameterSet, parameterSet);
      assert.equal(publicKey.toBytes().length, parameterSet.publicKeyBytes);
      const signature = api.sign(secretKey, message, { context });
      assert.equal(signature.length, parameterSet.signatureBytes);
      assert.equal(api.verify(publicKey, message, signature, { context }), true, parameterSet.name);
      assert.equal(api.verify(publicKey, message, signature), false, parameterSet.name + ' without context');
      const prehashed = api.signPrehash(secretKey, message, PreHash.SHA3_256);
      assert.equal(api.verifyPrehash(publicKey, message, prehashed, PreHash.SHA3_256), true);
      assert.equal(api.verifyPrehash(publicKey, message, prehashed, PreHash.SHA2_256), false);
      assert.equal(await api.verifyAsync(publicKey, message, await api.signAsync(secretKey, message)), true);
      const signer = new Signer(secretKey, { threads, cacheLayers: 0 });
      assert.ok(signer.publicKey.equals(publicKey));
      assert.equal(api.verify(publicKey, message, signer.sign(message)), true, parameterSet.name + ' signer');
      signer.close();
      secretKey.close();
    }
  });

  test(label + ': hedged signatures differ and verify; deterministic ones repeat', () => {
    const first = api.sign(pair.secretKey, message);
    const second = api.sign(pair.secretKey, message);
    assert.notDeepEqual(first.toBytes(), second.toBytes());
    assert.equal(api.verify(pair.publicKey, message, first), true);
    assert.equal(api.verify(pair.publicKey, message, second), true);
    assert.deepEqual(api.signDeterministic(pair.secretKey, message).toBytes(),
      api.signDeterministic(pair.secretKey, message).toBytes());
    const signer = new Signer(pair.secretKey, { threads });
    const a = signer.sign(message);
    const b = signer.sign(message);
    assert.notDeepEqual(a.toBytes(), b.toBytes());
    assert.equal(api.verify(pair.publicKey, message, a), true);
    assert.deepEqual(signer.signDeterministic(message).toBytes(), api.signDeterministic(pair.secretKey, message).toBytes());
    signer.close();
  });

  test(label + ': async variants match the sync ones', async () => {
    const { publicKey, secretKey } = await api.keygenAsync();
    const signature = await api.signDeterministicAsync(secretKey, message, { context });
    assert.deepEqual(signature.toBytes(), api.signDeterministic(secretKey, message, { context }).toBytes());
    const prehashed = await api.signPrehashDeterministicAsync(secretKey, message, PreHash.SHA2_512);
    assert.deepEqual(prehashed.toBytes(), api.signPrehashDeterministic(secretKey, message, PreHash.SHA2_512).toBytes());
    assert.equal(await api.verifyPrehashAsync(publicKey, message, await api.signPrehashAsync(secretKey, message, PreHash.SHAKE_256), PreHash.SHAKE_256), true);
    const signer = await Signer.create(secretKey, { threads });
    assert.deepEqual((await signer.signDeterministicAsync(message, { context })).toBytes(), signature.toBytes());
    assert.equal(api.verify(publicKey, message, await signer.signAsync(message)), true);
    assert.equal(api.verifyPrehash(publicKey, message, await signer.signPrehashAsync(message, PreHash.SHA3_512), PreHash.SHA3_512), true);
    assert.deepEqual((await signer.signPrehashDeterministicAsync(message, PreHash.SHA3_512)).toBytes(),
      api.signPrehashDeterministic(secretKey, message, PreHash.SHA3_512).toBytes());
    await signer.closeAsync();
  });

  test(label + ': tampered signature, message and context verify false', () => {
    const signature = api.sign(pair.secretKey, message, { context }).toBytes();
    assert.equal(api.verify(pair.publicKey, message, signature, { context }), true);
    for (const index of [0, set.publicKeyBytes, signature.length - 1]) {
      const tampered = signature.slice();
      tampered[index] ^= 1;
      assert.equal(api.verify(pair.publicKey, message, tampered, { context }), false, 'byte ' + index);
    }
    const other = message.slice();
    other[0] ^= 1;
    assert.equal(api.verify(pair.publicKey, other, signature, { context }), false);
    assert.equal(api.verify(pair.publicKey, message, signature, { context: encode('ctY') }), false);
    assert.equal(api.verify(pair.publicKey, message, signature.subarray(1), { context }), false, 'short');
    assert.equal(api.verify(pair.publicKey, message, new Uint8Array(signature.length + 1), { context }), false, 'long');
    assert.equal(api.verify(pair.publicKey, message, new Uint8Array(0), { context }), false, 'empty');
    const otherKey = api.keygen().publicKey;
    assert.equal(api.verify(otherKey, message, signature, { context }), false, 'other key');
  });

  test(label + ': wrong lengths and bad keys raise typed errors', () => {
    assert.throws(() => PublicKey.fromBytes(set, new Uint8Array(31)), (error) => error instanceof api.ArgumentError && error.code === 'ERR_BAD_LENGTH');
    assert.throws(() => SecretKey.fromBytes(set, new Uint8Array(63)), (error) => error instanceof api.ArgumentError && error.code === 'ERR_BAD_LENGTH');
    assert.throws(() => api.keygenFromSeed(set, new Uint8Array(47)), (error) => error instanceof api.ArgumentError && error.code === 'ERR_BAD_LENGTH');
    const inconsistent = pair.secretKey.exportBytes();
    inconsistent[set.secretKeyBytes - 1] ^= 1;
    assert.throws(() => SecretKey.fromBytes(set, inconsistent), (error) => error instanceof api.InvalidKeyError && error.status === -6 && /PK\.root|match|consistent/i.test(error.message));
    assert.throws(() => SecretKey.fromBytes(ParameterSet.SHA2_192S, pair.secretKey.exportBytes()), api.ArgumentError);
    const long = new Uint8Array(api.CONTEXT_BYTES_MAX + 1);
    assert.throws(() => api.sign(pair.secretKey, message, { context: long }), (error) => error instanceof api.ArgumentError && error.code === 'ERR_CONTEXT_TOO_LONG');
    assert.throws(() => api.verify(pair.publicKey, message, new Uint8Array(set.signatureBytes), { context: long }), (error) => error.code === 'ERR_CONTEXT_TOO_LONG');
    assert.ok(api.sign(pair.secretKey, message, { context: long.subarray(1) }) instanceof Signature);
    assert.throws(() => new Signer(pair.secretKey).sign(message, { context: long }), (error) => error.code === 'ERR_CONTEXT_TOO_LONG');
  });

  test(label + ': wrong types never reach the library', async () => {
    assert.throws(() => api.sign(pair.publicKey, message), TypeError);
    assert.throws(() => api.verify(pair.secretKey, message, new Uint8Array(1)), /got a SecretKey/);
    assert.throws(() => api.sign(pair.secretKey.exportBytes(), message), TypeError);
    assert.throws(() => api.verify(pair.publicKey.toBytes(), message, new Uint8Array(1)), TypeError);
    assert.throws(() => api.keygen(1), TypeError);
    assert.throws(() => api.keygen('SLH-DSA-SHA2-128s'), TypeError);
    assert.throws(() => PublicKey.fromBytes(1, new Uint8Array(32)), TypeError);
    assert.throws(() => api.sign(pair.secretKey, 'text'), /TextEncoder/);
    assert.throws(() => api.sign(pair.secretKey, Array.from(message)), TypeError);
    assert.throws(() => api.sign(pair.secretKey, new Uint16Array(4)), TypeError);
    assert.throws(() => api.sign(pair.secretKey, message, { ctx: context }), /unknown option/);
    assert.throws(() => api.sign(pair.secretKey, message, context), /unknown option|options/);
    assert.throws(() => api.signPrehash(pair.secretKey, message, 1), TypeError);
    assert.throws(() => api.signPrehash(pair.secretKey, message), TypeError);
    assert.throws(() => api.verify(pair.publicKey, message, 'sig'), TypeError);
    assert.throws(() => new Signer(pair.publicKey), TypeError);
    assert.throws(() => new Signer(pair.secretKey, { threads: -1 }), RangeError);
    assert.throws(() => new Signer(pair.secretKey, { threads: 17 }), RangeError);
    assert.throws(() => new Signer(pair.secretKey, { cacheLayers: 3 }), RangeError);
    assert.throws(() => new Signer(pair.secretKey, { cache: 2 }), /unknown Signer option/);
    await assert.rejects(api.signAsync(pair.publicKey, message), TypeError);
    assert.throws(() => new ParameterSet(), TypeError);
    assert.throws(() => new PublicKey(), TypeError);
    assert.throws(() => new SecretKey(), TypeError);
    assert.throws(() => new Signature(), TypeError);
    assert.throws(() => ParameterSet.fromName('SLH-DSA-SHA2-128S'), api.ArgumentError);
    assert.equal(ParameterSet.fromName('SLH-DSA-SHAKE-256f'), ParameterSet.SHAKE_256F);
    assert.equal(ParameterSet.DEFAULT, ParameterSet.SHA2_128S);
    assert.equal(api.keygen().publicKey.parameterSet, ParameterSet.SHA2_128S);
    assert.ok(Object.isFrozen(ParameterSet.SHA2_128S));
    assert.throws(() => { api.sign = null; }, TypeError);
    assert.throws(() => { ParameterSet.SHA2_128S = null; }, TypeError);
  });

  test(label + ': secret keys are redacted, exported only explicitly, wiped on close', () => {
    const { secretKey } = api.keygen();
    const secretHex = toHex(secretKey.exportBytes()).toLowerCase();
    for (const shown of [String(secretKey), JSON.stringify({ secretKey }), inspect(secretKey), inspect({ secretKey }, { depth: 5, showHidden: true })]) {
      assert.ok(!shown.toLowerCase().includes(secretHex.slice(0, 16)), shown);
      assert.ok(shown.includes('redacted'), shown);
    }
    assert.ok(!JSON.stringify(new Signer(secretKey, { threads: 1, cacheLayers: 0 })).includes(secretHex.slice(0, 16)));
    const exported = secretKey.exportBytes();
    assert.deepEqual(SecretKey.fromBytes(set, exported).exportBytes(), exported);
    secretKey.close();
    secretKey.close();
    assert.equal(secretKey.closed, true);
    assert.throws(() => secretKey.exportBytes(), api.ClosedError);
    assert.throws(() => api.sign(secretKey, message), api.ClosedError);
    assert.throws(() => new Signer(secretKey), api.ClosedError);
    const scoped = SecretKey.fromBytes(set, exported);
    scoped[Symbol.dispose ?? Symbol.for('Symbol.dispose')]();
    assert.equal(scoped.closed, true);
  });

  test(label + ': signer use after close and concurrent use', async () => {
    const signer = new Signer(pair.secretKey, { threads });
    signer.close();
    signer.close();
    assert.equal(signer.closed, true);
    assert.throws(() => signer.sign(message), (error) => error instanceof api.ClosedError && error.code === 'ERR_BAD_HANDLE');
    assert.throws(() => signer.publicKey, api.ClosedError);
    await assert.rejects(signer.signAsync(message), api.ClosedError);
    const scoped = new Signer(pair.secretKey, { threads, cacheLayers: 1 });
    scoped[Symbol.dispose ?? Symbol.for('Symbol.dispose')]();
    assert.throws(() => scoped.sign(message), api.ClosedError);

    const busy = new Signer(pair.secretKey, { threads });
    const pending = Array.from({ length: 4 }, (_, index) => busy.signDeterministicAsync(message, { context: encode('c' + index) }));
    assert.throws(() => busy.sign(message), (error) => error instanceof api.BusyError && error.code === 'ERR_BUSY');
    assert.throws(() => busy.close(), api.BusyError);
    const results = await Promise.all(pending);
    results.forEach((signature, index) => assert.equal(api.verify(pair.publicKey, message, signature, { context: encode('c' + index) }), true));
    const last = busy.signAsync(message);
    await busy.closeAsync();
    assert.equal(api.verify(pair.publicKey, message, await last), true);
    assert.equal(busy.closed, true);
  });

  test(label + ': init with a bad cache layer count or thread count is an error', () => {
    if (api.info.backend === 'wasm') {
      assert.throws(() => new Signer(pair.secretKey, { threads: 2 }), (error) => error instanceof api.ArgumentError && error.code === 'ERR_BAD_THREAD_COUNT');
    } else {
      const signer = new Signer(pair.secretKey, { threads: 16, cacheLayers: 0 });
      assert.equal(api.verify(pair.publicKey, message, signer.sign(message)), true);
      signer.close();
    }
  });
}

/** Byte-for-byte agreement between two backends. */
export function runCrossBackend(native, wasm) {
  test('native and wasm agree', () => {
    const seed = Uint8Array.from({ length: 48 }, (_, index) => 255 - index);
    const a = native.keygenFromSeed(native.ParameterSet.SHA2_128S, seed);
    const b = wasm.keygenFromSeed(wasm.ParameterSet.SHA2_128S, seed);
    assert.deepEqual(a.secretKey.exportBytes(), b.secretKey.exportBytes());
    const msg = encode('cross');
    const nativeSig = native.signDeterministic(a.secretKey, msg).toBytes();
    assert.deepEqual(wasm.signDeterministic(b.secretKey, msg).toBytes(), nativeSig);
    assert.equal(wasm.verify(b.publicKey, msg, native.sign(a.secretKey, msg).toBytes()), true);
    assert.equal(native.verify(a.publicKey, msg, wasm.sign(b.secretKey, msg).toBytes()), true);
    assert.throws(() => wasm.sign(a.secretKey, msg), TypeError, 'keys do not cross backends');
  });
}

/** Agreement with the C library called directly, through a small C program
 * (test/c_helper.c, built by scripts/build-native.mjs) when it exists. */
export function runCrossC(api, helper) {
  test('binding and C library verify each other', { skip: existsSync(helper) ? false : 'no C helper at ' + helper }, () => {
    const { publicKey, secretKey } = api.keygen();
    const msg = encode('c cross check');
    const ctx = encode('c ctx');
    const run = (...args) => execFileSync(helper, args, { encoding: 'utf8' }).trim();
    const bindingSig = toHex(api.sign(secretKey, msg, { context: ctx }).toBytes());
    assert.equal(run('verify', '1', toHex(publicKey.toBytes()), toHex(msg), toHex(ctx), bindingSig), '0');
    const cSig = run('sign', '1', toHex(secretKey.exportBytes()), toHex(msg), toHex(ctx));
    assert.equal(api.verify(publicKey, msg, fromHex(cSig), { context: ctx }), true);
    assert.equal(run('sign-deterministic', '1', toHex(secretKey.exportBytes()), toHex(msg), toHex(ctx)),
      toHex(api.signDeterministic(secretKey, msg, { context: ctx }).toBytes()));
  });
}
