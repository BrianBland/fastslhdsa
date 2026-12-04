// Compiles the Node-API addon of every release target from a dist tree
// (zig-out/dist/<target>/{lib,include}, made by zig build dist) with zig cc.
//   node scripts/prebuild.mjs <dist-dir> <addons-out-dir> [--targets t1,t2]
// Writes <addons-out-dir>/<target>/fastslhdsa.node. Needs Zig (zig cc).
import { existsSync } from 'node:fs';
import path from 'node:path';
import { ADDON_TARGETS, compileAddon, findZig, fail } from './common.mjs';

const [distArg, outArg, ...rest] = process.argv.slice(2);
if (distArg === undefined || outArg === undefined) fail('usage: node scripts/prebuild.mjs <dist-dir> <addons-out-dir> [--targets t1,t2]');
const dist = path.resolve(distArg);
const out = path.resolve(outArg);
const flag = rest.indexOf('--targets');
const targets = flag >= 0 ? rest[flag + 1].split(',') : Object.keys(ADDON_TARGETS);
const zig = findZig();
for (const target of targets) {
  if (!existsSync(path.join(dist, target))) fail('no ' + path.join(dist, target) + ' (run zig build dist)');
  console.log('fastslhdsa: addon for ' + target + ' -> ' + compileAddon(zig, dist, target, out));
}
