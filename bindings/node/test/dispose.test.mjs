// using / await using (explicit resource management), where the runtime has it.
import { test } from 'node:test';
import assert from 'node:assert/strict';

let supported = true;
try {
  new Function('{ using resource = null; }');
} catch {
  supported = false;
}

test('using and await using close keys and signers', { skip: supported ? false : 'this runtime has no using declarations' }, async () => {
  const { check } = await import('./dispose-syntax.mjs');
  await check(assert);
});
