// npm install hook. A packed release ships every addon and the wasm module
// and needs nothing here. A git checkout builds them from the sources with
// Zig (pinned version, on PATH or in $ZIG). Never downloads anything.
import { existsSync } from 'node:fs';
import { createRequire } from 'node:module';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import { packageDir, repoDir, generate } from './common.mjs';

const require = createRequire(import.meta.url);
const generatedReady = existsSync(path.join(packageDir, 'lib', 'core.cjs'));
const wasmReady = existsSync(path.join(packageDir, 'lib', 'fastslhdsa.wasm'));
let target = null;
try {
  target = require('../lib/native.cjs').currentTarget();
} catch (error) {
  console.warn(error.message);
}
const addonReady = target === null || existsSync(path.join(packageDir, 'prebuilds', target, 'fastslhdsa.node'));

if (generatedReady && wasmReady && addonReady) process.exit(0);
if (!existsSync(path.join(repoDir, 'build.zig'))) {
  if (!generatedReady) generate();
  console.error('fastslhdsa: this package has neither a prebuilt addon for ' + target +
    ' nor the library sources to build one.');
  process.exit(1);
}
const build = [path.join(packageDir, 'scripts', 'build-native.mjs')];
if (target === null) build.push('--targets', 'none');
execFileSync(process.execPath, build, { stdio: 'inherit' });
