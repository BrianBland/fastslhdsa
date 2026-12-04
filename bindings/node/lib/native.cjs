'use strict';
// Loads the prebuilt Node-API addon of exactly this platform. There is no
// fallback: a platform without an addon is an error naming what to do.

const fs = require('node:fs');
const path = require('node:path');

/** process.platform-process.arch[-libc] to the release target triple. */
const TARGETS = Object.freeze({
  'linux-x64-gnu': 'x86_64-linux-gnu',
  'linux-x64-musl': 'x86_64-linux-musl',
  'linux-arm64-gnu': 'aarch64-linux-gnu',
  'linux-arm64-musl': 'aarch64-linux-musl',
  'darwin-x64': 'x86_64-macos',
  'darwin-arm64': 'aarch64-macos',
  'win32-x64': 'x86_64-windows-gnu',
  'win32-arm64': 'aarch64-windows-gnu',
});

const ADDON_FILE = 'fastslhdsa.node';

/** "gnu" or "musl": the C library this Node process runs on. */
function linuxLibc() {
  const report = typeof process.report?.getReport === 'function' ? process.report.getReport() : null;
  const header = report === null ? null : (typeof report === 'string' ? JSON.parse(report) : report).header;
  if (header !== null && header !== undefined) return header.glibcVersionRuntime ? 'gnu' : 'musl';
  throw new Error('fastslhdsa: cannot tell glibc from musl (process.report is unavailable)');
}

function platformKey() {
  const base = process.platform + '-' + process.arch;
  return process.platform === 'linux' ? base + '-' + linuxLibc() : base;
}

/** The release target triple of this process, or throws for an unsupported platform. */
function currentTarget() {
  const key = platformKey();
  const target = TARGETS[key];
  if (target === undefined) {
    throw new Error('fastslhdsa: no native addon for ' + key + '. Supported: ' + Object.keys(TARGETS).join(', ') +
      '. The WebAssembly build works everywhere: import "fastslhdsa/wasm" explicitly.');
  }
  return target;
}

function addonPath(target) {
  return path.join(__dirname, '..', 'prebuilds', target, ADDON_FILE);
}

function load() {
  const target = currentTarget();
  const file = addonPath(target);
  if (!fs.existsSync(file)) {
    throw new Error('fastslhdsa: the native addon for ' + target + ' is missing (' + file + '). ' +
      'This install neither shipped one nor built one from source. Build it with Zig 0.17.1 on PATH: ' +
      '"npm run build:native" in ' + path.join(__dirname, '..') + ' (see its README). ' +
      'Or import "fastslhdsa/wasm" explicitly for the WebAssembly build.');
  }
  return require(file);
}

module.exports = { load, currentTarget, addonPath, TARGETS, ADDON_FILE };
