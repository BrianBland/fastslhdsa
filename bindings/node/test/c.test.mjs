import * as api from 'fastslhdsa';
import { runCrossC } from './suite.mjs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const helper = process.env.FASTSLHDSA_C_HELPER ??
  path.join(path.dirname(fileURLToPath(import.meta.url)), '..', 'build', process.platform === 'win32' ? 'c_helper.exe' : 'c_helper');
runCrossC(api, helper);
