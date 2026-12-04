// Run: node examples/sign.mjs
import { ParameterSet, PreHash, SecretKey, Signer, keygen, sign, signPrehash, verify, verifyPrehash, info } from 'fastslhdsa';

const encoder = new TextEncoder();
const message = encoder.encode('pay 10 USD to alice');
const context = encoder.encode('example-app v1');

console.log('fastslhdsa', info.version, 'backend', info.backend, 'cpu', info.cpuVariant);

// One-shot signing with a fresh key pair (SLH-DSA-SHA2-128s).
const { publicKey, secretKey } = keygen(ParameterSet.SHA2_128S);
const signature = sign(secretKey, message, { context });
console.log('signature bytes', signature.length, 'valid', verify(publicKey, message, signature, { context }));
console.log('tampered message valid', verify(publicKey, encoder.encode('pay 99 USD to mallory'), signature, { context }));

// Keys move as bytes; the secret key is validated when it is read back.
const stored = secretKey.exportBytes();
const restored = SecretKey.fromBytes(ParameterSet.SHA2_128S, stored);
stored.fill(0);
console.log('restored key', String(restored));

// HashSLH-DSA: the library hashes the message.
const prehashed = signPrehash(restored, message, PreHash.SHA2_256);
console.log('pre-hash valid', verifyPrehash(publicKey, message, prehashed, PreHash.SHA2_256));

// Many signatures: a Signer with threads and the layer cache.
const signer = await Signer.create(restored);
try {
  const started = performance.now();
  const signatures = [];
  for (let index = 0; index < 10; index += 1) signatures.push(await signer.signAsync(message, { context }));
  const elapsed = (performance.now() - started) / signatures.length;
  console.log('signer: ' + elapsed.toFixed(2) + ' ms per signature, all valid', signatures.every((s) => verify(publicKey, message, s, { context })));
} finally {
  signer.close();
  restored.close();
  secretKey.close();
}
