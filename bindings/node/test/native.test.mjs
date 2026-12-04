import * as api from 'fastslhdsa';
import { runSuite } from './suite.mjs';
import { test } from 'node:test';
import assert from 'node:assert/strict';

runSuite(api, 'native');

test('native: the default entry point in Node is the addon', () => {
  assert.equal(api.info.backend, 'native');
  assert.equal(api.info.abiVersion, 1);
});

test('native: async signing does not block the event loop', async () => {
  const { secretKey } = api.keygen(api.ParameterSet.SHA2_256S);
  let ticks = 0;
  const timer = setInterval(() => { ticks += 1; }, 1);
  const started = performance.now();
  await Promise.all([api.signAsync(secretKey, new Uint8Array(1)), api.signAsync(secretKey, new Uint8Array(2))]);
  const elapsed = performance.now() - started;
  clearInterval(timer);
  assert.ok(ticks >= Math.min(5, elapsed / 4), 'timer ticked ' + ticks + ' times in ' + elapsed.toFixed(1) + ' ms');
});

test('native: CommonJS and ESM entry points share one API', async () => {
  const { createRequire } = await import('node:module');
  const cjs = createRequire(import.meta.url)('fastslhdsa');
  assert.equal(cjs.ParameterSet, api.ParameterSet);
  assert.equal(cjs.sign, api.sign);
});
