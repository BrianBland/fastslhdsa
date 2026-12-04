// Latency of SLH-DSA-SHA2-128s through the binding; prints one JSON line of
// median milliseconds. node bench/bench.mjs [iterations] [wasm]
const iterations = Number(process.argv[2] ?? 20);
const api = process.argv[3] === 'wasm' ? await import('fastslhdsa/wasm') : await import('fastslhdsa');
const { ParameterSet, Signer } = api;

const message = new Uint8Array(32).fill(7);
const { publicKey, secretKey } = api.keygenFromSeed(ParameterSet.SHA2_128S, new Uint8Array(48).fill(1));

function median(run) {
  const times = [];
  for (let index = 0; index < iterations; index += 1) {
    const started = process.hrtime.bigint();
    run();
    times.push(Number(process.hrtime.bigint() - started) / 1e6);
  }
  times.sort((a, b) => a - b);
  return times[Math.floor(times.length / 2)];
}

const signature = api.sign(secretKey, message);
const result = { backend: api.info.backend };
result.sign_oneshot_ms = median(() => api.sign(secretKey, message));
for (const threads of api.info.backend === 'wasm' ? [1] : [1, 4]) {
  const signer = new Signer(secretKey, { threads, cacheLayers: 2 });
  signer.sign(message);
  result['signer_t' + threads + '_ms'] = median(() => signer.sign(message));
  signer.close();
}
result.verify_ms = median(() => { if (!api.verify(publicKey, message, signature)) throw new Error('verify'); });
console.log(JSON.stringify(result));
