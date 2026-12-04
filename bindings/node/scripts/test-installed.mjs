// Installs a packed fastslhdsa tarball into a fresh temporary project and
// runs the test suite against the installed package, not the source tree.
//   node scripts/test-installed.mjs <tarball> [<vectors-dir>]
// <vectors-dir> defaults to the repository's vectors/. FASTSLHDSA_C_HELPER,
// when set, enables the C cross-check.
import { cpSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { execFileSync } from 'node:child_process';
import os from 'node:os';
import path from 'node:path';
import { packageDir, repoDir, fail } from './common.mjs';

const [tarballArg, vectorsArg] = process.argv.slice(2);
if (tarballArg === undefined) fail('usage: node scripts/test-installed.mjs <tarball> [<vectors-dir>]');
const tarball = path.resolve(tarballArg);
const vectors = path.resolve(vectorsArg ?? path.join(repoDir, 'vectors'));
const project = mkdtempSync(path.join(os.tmpdir(), 'fastslhdsa-installed-'));
const shell = process.platform === 'win32';
const npm = shell ? 'npm.cmd' : 'npm';
try {
  writeFileSync(path.join(project, 'package.json'), JSON.stringify({ name: 'fastslhdsa-installed-test', private: true, type: 'module' }));
  execFileSync(npm, ['install', '--no-audit', '--no-fund', tarball], { cwd: project, stdio: 'inherit', shell });
  cpSync(path.join(packageDir, 'test'), path.join(project, 'test'), { recursive: true });
  cpSync(path.join(packageDir, 'examples'), path.join(project, 'examples'), { recursive: true });
  const env = { ...process.env, FASTSLHDSA_VECTORS: vectors };
  execFileSync(process.execPath, ['examples/sign.mjs'], { cwd: project, stdio: 'inherit', env });
  execFileSync(process.execPath, ['--test', 'test/native.test.mjs', 'test/wasm.test.mjs', 'test/c.test.mjs', 'test/dispose.test.mjs'],
    { cwd: project, stdio: 'inherit', env });
  console.log('fastslhdsa: installed package passed in ' + project);
} finally {
  if (process.env.FASTSLHDSA_KEEP_TEST_PROJECT === undefined) rmSync(project, { recursive: true, force: true });
}
