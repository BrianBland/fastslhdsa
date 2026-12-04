// Builds this package from the repository sources for the host (or the
// targets named): the Zig library, the addon, the wasm module and the
// generated JS. Needs Zig (pinned version): $ZIG, zig on PATH, or python3 -m ziglang.
//   node scripts/build-native.mjs [--targets t1,t2|none] [--no-wasm] [--c-programs]
import { existsSync } from 'node:fs';
import { createRequire } from 'node:module';
import path from 'node:path';
import { packageDir, repoDir, findZig, compileAddon, copyWasm, generate, compileCPrograms, fail, run, WASM_TARGET } from './common.mjs';

const require = createRequire(import.meta.url);
const hostTarget = () => require('../lib/native.cjs').currentTarget();
const args = process.argv.slice(2);
const targetsFlag = args.indexOf('--targets');
const named = targetsFlag >= 0 ? args[targetsFlag + 1] : hostTarget();
const targets = named === 'none' ? [] : named.split(',');
const wasm = !args.includes('--no-wasm');

if (!existsSync(path.join(repoDir, 'build.zig'))) {
  fail('no library sources at ' + repoDir + ': build from a checkout of the fastslhdsa repository (bindings/node).');
}
const zig = findZig();
const prefix = path.join(packageDir, 'build', 'zig-out');
const steps = targets.map((target) => 'dist-' + target).concat(wasm ? ['dist-' + WASM_TARGET] : []);
console.log('fastslhdsa: zig build ' + steps.join(' ') + ' (takes a few minutes)');
// FASTSLHDSA_ZIG_JOBS=<n> limits the build to n parallel jobs (zig build -j<n>).
const jobs = process.env.FASTSLHDSA_ZIG_JOBS === undefined ? [] : ['-j' + process.env.FASTSLHDSA_ZIG_JOBS];
run(zig, ['build', ...jobs, ...steps, '--prefix', prefix], { cwd: repoDir });
const dist = path.join(prefix, 'dist');
for (const target of targets) compileAddon(zig, dist, target, path.join(packageDir, 'prebuilds'));
if (wasm) copyWasm(dist);
if (args.includes('--c-programs')) compileCPrograms(zig, dist, hostTarget());
generate();
console.log('fastslhdsa: built ' + (targets.length === 0 ? 'no addon' : targets.join(', ')) + (wasm ? ' and the wasm module' : ''));
