// Assembles and packs the npm package from prebuilt pieces; no compiler.
//   node scripts/package.mjs <dist-dir> <addons-dir> <out-dir>
// <dist-dir>: zig build dist output (only wasm32-freestanding/lib/fastslhdsa.wasm is read).
// <addons-dir>: scripts/prebuild.mjs output (<target>/fastslhdsa.node for every target).
// Writes <out-dir>/fastslhdsa-<version>.tgz and prints its path.
import { cpSync, existsSync, mkdirSync, rmSync, readFileSync } from 'node:fs';
import { execFileSync } from 'node:child_process';
import path from 'node:path';
import { ADDON_TARGETS, ADDON_FILE, packageDir, copyWasm, generate, fail } from './common.mjs';

const [distArg, addonsArg, outArg] = process.argv.slice(2);
if (outArg === undefined) fail('usage: node scripts/package.mjs <dist-dir> <addons-dir> <out-dir>');
const addons = path.resolve(addonsArg);
const out = path.resolve(outArg);
const prebuilds = path.join(packageDir, 'prebuilds');
rmSync(prebuilds, { recursive: true, force: true });
for (const target of Object.keys(ADDON_TARGETS)) {
  const file = path.join(addons, target, ADDON_FILE);
  if (!existsSync(file)) fail('missing addon ' + file + ': every target ships in the package');
  mkdirSync(path.join(prebuilds, target), { recursive: true });
  cpSync(file, path.join(prebuilds, target, ADDON_FILE));
}
copyWasm(path.resolve(distArg));
generate();
mkdirSync(out, { recursive: true });
const npm = process.platform === 'win32' ? 'npm.cmd' : 'npm';
const result = JSON.parse(execFileSync(npm, ['pack', '--json', '--pack-destination', out], { cwd: packageDir, encoding: 'utf8', shell: process.platform === 'win32' }));
const version = JSON.parse(readFileSync(path.join(packageDir, 'package.json'), 'utf8')).version;
const tarball = path.join(out, result[0].filename);
if (result[0].version !== version) fail('packed version ' + result[0].version + ' differs from package.json ' + version);
console.log(tarball);
