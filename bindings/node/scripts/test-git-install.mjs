// Tests the git install path from a clean directory: clone, npm install
// (builds with Zig), npm pack, then the installed-package tests on that tarball.
//   node scripts/test-git-install.mjs <repo-url-or-path> [<ref>]
import { mkdtempSync, rmSync } from 'node:fs';
import { execFileSync } from 'node:child_process';
import os from 'node:os';
import path from 'node:path';
import { fail } from './common.mjs';

const [repo, ref] = process.argv.slice(2);
if (repo === undefined) fail('usage: node scripts/test-git-install.mjs <repo-url-or-path> [<ref>]');
const shell = process.platform === 'win32';
const npm = shell ? 'npm.cmd' : 'npm';
const work = mkdtempSync(path.join(os.tmpdir(), 'fastslhdsa-git-'));
try {
  const clone = path.join(work, 'fastslhdsa');
  execFileSync('git', ['clone', '--depth', '1', ...(ref ? ['--branch', ref] : []), repo, clone], { stdio: 'inherit' });
  const pkg = path.join(clone, 'bindings', 'node');
  execFileSync(npm, ['install', '--no-audit', '--no-fund'], { cwd: pkg, stdio: 'inherit', shell });
  const packed = JSON.parse(execFileSync(npm, ['pack', '--json', '--pack-destination', work], { cwd: pkg, encoding: 'utf8', shell }));
  const tarball = path.join(work, packed[0].filename);
  execFileSync(process.execPath, [path.join(pkg, 'scripts', 'test-installed.mjs'), tarball, path.join(clone, 'vectors')], { stdio: 'inherit' });
  console.log('fastslhdsa: git install path passed');
} finally {
  if (process.env.FASTSLHDSA_KEEP_TEST_PROJECT === undefined) rmSync(work, { recursive: true, force: true });
}
