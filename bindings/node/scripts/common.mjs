// Builds the Node-API addon with zig cc, for any release target, from a
// library tree laid out like zig-out/dist/<target>/{lib,include}. No
// node-gyp, no compiler but Zig.
import { execFileSync } from 'node:child_process';
import { existsSync, mkdirSync, readFileSync, writeFileSync, rmSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

export const packageDir = path.join(path.dirname(fileURLToPath(import.meta.url)), '..');
/** The repository root when the package sits in its source tree (bindings/node). */
export const repoDir = path.join(packageDir, '..', '..');
export const ADDON_FILE = 'fastslhdsa.node';
export const WASM_FILE = 'fastslhdsa.wasm';
export const WASM_TARGET = 'wasm32-freestanding';

/** Release target triple to the zig cc target and the extra flags of its platform. */
export const ADDON_TARGETS = Object.freeze({
  'x86_64-linux-gnu': { zig: 'x86_64-linux-gnu.2.17', flags: [] },
  'x86_64-linux-musl': { zig: 'x86_64-linux-musl', flags: ['-dynamic'] },
  'aarch64-linux-gnu': { zig: 'aarch64-linux-gnu.2.17', flags: [] },
  'aarch64-linux-musl': { zig: 'aarch64-linux-musl', flags: ['-dynamic'] },
  'x86_64-macos': { zig: 'x86_64-macos', flags: ['-Wl,-undefined,dynamic_lookup'] },
  'aarch64-macos': { zig: 'aarch64-macos', flags: ['-Wl,-undefined,dynamic_lookup'] },
  'x86_64-windows-gnu': { zig: 'x86_64-windows-gnu', flags: ['-lbcrypt', '-lntdll'], machine: 'i386:x86-64' },
  'aarch64-windows-gnu': { zig: 'aarch64-windows-gnu', flags: ['-lbcrypt', '-lntdll'], machine: 'arm64' },
});

export function fail(message) {
  console.error('fastslhdsa: ' + message);
  process.exit(1);
}

/** The Zig version the library pins (build.zig.zon minimum_zig_version). */
export function requiredZigVersion() {
  const zon = readFileSync(path.join(repoDir, 'build.zig.zon'), 'utf8');
  const match = zon.match(/\.minimum_zig_version = "([^"]+)"/);
  if (match === null) fail('build.zig.zon has no minimum_zig_version');
  return match[1];
}

function zigVersion(command) {
  try {
    return execFileSync(command[0], [...command.slice(1), 'version'], { encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'] }).trim();
  } catch {
    return null;
  }
}

/** The Zig to build with, as [command, ...args], checked against the pinned
 * version. Looked up in this order, and only these: $ZIG, zig on PATH, and the
 * ziglang Python package (python3 -m ziglang, from pip install ziglang==<version>). */
export function findZig() {
  const required = requiredZigVersion();
  const python = process.platform === 'win32' ? 'python' : 'python3';
  const candidates = process.env.ZIG !== undefined ? [[process.env.ZIG]] : [['zig'], [python, '-m', 'ziglang']];
  const found = [];
  for (const command of candidates) {
    const version = zigVersion(command);
    if (version === required) return command;
    if (version !== null) found.push(command.join(' ') + ' is ' + version);
  }
  fail('building from source needs Zig ' + required + (found.length ? ' (found: ' + found.join('; ') + ')' : '') +
    '. Install it from https://ziglang.org/download/ and put zig on PATH, or set ZIG=/path/to/zig, ' +
    'or pip install ziglang==' + required + '; then install again.');
}

/** Runs a command; a command given as an array carries its leading arguments. */
export function run(command, args, options = {}) {
  const [file, ...leading] = Array.isArray(command) ? command : [command];
  execFileSync(file, [...leading, ...args], { stdio: 'inherit', ...options });
}

/** Import library of node.exe for the napi_* functions the addon calls
 * (Windows resolves them from the host executable at load time). */
function nodeImportLibrary(zig, machine, workDir) {
  const source = readFileSync(path.join(packageDir, 'src', 'addon.c'), 'utf8');
  const names = [...new Set(source.match(/\bnapi_[a-z0-9_]+(?=\()/g))].filter((name) => name !== 'napi_module_register').sort();
  const def = path.join(workDir, 'node.def');
  writeFileSync(def, 'LIBRARY node.exe\nEXPORTS\n' + names.map((name) => '    ' + name + '\n').join(''));
  const lib = path.join(workDir, 'node.lib');
  run(zig, ['dlltool', '-m', machine, '-d', def, '-l', lib]);
  return lib;
}

/** The static library of a dist target. On Windows the DLL's import library
 * is fastslhdsa.lib, so the static one must carry another name. */
const STATIC_LIBRARY_NAMES = ['libfastslhdsa.a', 'fastslhdsa_static.lib', 'libfastslhdsa.lib'];

function staticLibrary(libDir) {
  for (const name of STATIC_LIBRARY_NAMES) {
    const file = path.join(libDir, name);
    if (existsSync(file)) return file;
  }
  fail('no static library (' + STATIC_LIBRARY_NAMES.join(', ') + ') in ' + libDir);
}

/** Compiles prebuilds/<target>/fastslhdsa.node from distDir/<target>/. */
export function compileAddon(zig, distDir, target, outDir) {
  const spec = ADDON_TARGETS[target];
  if (spec === undefined) fail('unknown addon target ' + target);
  const libDir = path.join(distDir, target, 'lib');
  const includeDir = path.join(distDir, target, 'include');
  if (!existsSync(path.join(includeDir, 'fastslhdsa.h'))) fail('no ' + path.join(includeDir, 'fastslhdsa.h'));
  const targetOut = path.join(outDir, target);
  const workDir = path.join(packageDir, 'build', 'work', target);
  mkdirSync(targetOut, { recursive: true });
  mkdirSync(workDir, { recursive: true });
  const extra = spec.machine === undefined ? [] : [nodeImportLibrary(zig, spec.machine, workDir)];
  const output = path.join(targetOut, ADDON_FILE);
  run(zig, ['cc', '-target', spec.zig, '-DFASTSLHDSA_STATIC', '-O2', '-fPIC', '-shared', '-std=c99', '-s', '-Wall', '-Wextra', '-Werror',
    '-I', path.join(packageDir, 'src', 'node-api'), '-I', includeDir,
    path.join(packageDir, 'src', 'addon.c'), staticLibrary(libDir), ...extra, ...spec.flags, '-o', output]);
  rmSync(workDir, { recursive: true, force: true });
  for (const leftover of ['fastslhdsa.lib', 'fastslhdsa.pdb']) rmSync(path.join(targetOut, leftover), { force: true });
  return output;
}

function readLeb(bytes, offset) {
  let value = 0;
  let shift = 0;
  let index = offset;
  for (;;) {
    const byte = bytes[index];
    index += 1;
    value += (byte & 0x7f) * 2 ** shift;
    if ((byte & 0x80) === 0) return [value, index];
    shift += 7;
    if (shift > 35) throw new Error('bad LEB128 in wasm');
  }
}

/** The module without its .debug_* custom sections (names and code kept). */
export function stripWasmDebug(bytes) {
  const header = 8;
  const parts = [bytes.subarray(0, header)];
  let offset = header;
  while (offset < bytes.length) {
    const start = offset;
    const id = bytes[offset];
    const [size, body] = readLeb(bytes, offset + 1);
    offset = body + size;
    if (id === 0) {
      const [nameLength, nameStart] = readLeb(bytes, body);
      const name = new TextDecoder().decode(bytes.subarray(nameStart, nameStart + nameLength));
      if (name.startsWith('.debug')) continue;
    }
    parts.push(bytes.subarray(start, offset));
  }
  if (offset !== bytes.length) throw new Error('truncated wasm module');
  return Buffer.concat(parts);
}

/** Copies distDir/wasm32-freestanding/lib/fastslhdsa.wasm into lib/, stripped. */
export function copyWasm(distDir) {
  const source = path.join(distDir, WASM_TARGET, 'lib', WASM_FILE);
  if (!existsSync(source)) fail('no ' + source);
  const stripped = stripWasmDebug(readFileSync(source));
  new WebAssembly.Module(stripped);
  writeFileSync(path.join(packageDir, 'lib', WASM_FILE), stripped);
}

/** Runs scripts/build.mjs (generated JS and types). */
export function generate() {
  run(process.execPath, [path.join(packageDir, 'scripts', 'build.mjs')]);
}

/** Builds the host's C programs of the cross-check test and the benchmark
 * (build/c_helper, build/bench_c), linked to the same static library. */
export function compileCPrograms(zig, distDir, target) {
  const spec = ADDON_TARGETS[target];
  const suffix = process.platform === 'win32' ? '.exe' : '';
  const outputs = [];
  for (const [source, name] of [['test/c_helper.c', 'c_helper'], ['bench/bench_c.c', 'bench_c']]) {
    const out = path.join(packageDir, 'build', name + suffix);
    mkdirSync(path.dirname(out), { recursive: true });
    run(zig, ['cc', '-target', spec.zig, '-DFASTSLHDSA_STATIC', '-O2', '-std=c99', '-I', path.join(distDir, target, 'include'),
      path.join(packageDir, source), staticLibrary(path.join(distDir, target, 'lib')),
      ...spec.flags.filter((flag) => flag.startsWith('-l')), '-o', out]);
    outputs.push(out);
  }
  return outputs;
}
