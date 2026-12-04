import * as api from 'fastslhdsa/wasm';
import * as native from 'fastslhdsa';
import { runSuite, runCrossBackend } from './suite.mjs';
import { test } from 'node:test';
import assert from 'node:assert/strict';

runSuite(api, 'wasm');
runCrossBackend(native, api);

test('wasm: the explicit entry point is the WebAssembly build', () => {
  assert.equal(api.info.backend, 'wasm');
  assert.equal(api.info.cpuVariant, 'portable');
});
