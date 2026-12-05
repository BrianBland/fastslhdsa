// Times the JavaScript binding as the bench/bindings harness contract says and
// prints one JSON line per (parameter set, scenario) on stdout.
//   node harness.mjs native   the Node-API addon (language "Node.js")
//   node harness.mjs wasm     the WebAssembly build (language "WebAssembly")
// Runs from a project where the packed fastslhdsa tarball is installed.

const BACKENDS = {
  native: { language: 'Node.js', entry: 'fastslhdsa', singleThreaded: false, cacheLayers: 2 },
  // The binding's WebAssembly default is one cached layer: building two takes
  // minutes in single-threaded portable code.
  wasm: { language: 'WebAssembly', entry: 'fastslhdsa/wasm', singleThreaded: true, cacheLayers: 1 },
};
const SCENARIOS_DEFAULT = 'keygen,sign,signer_1,signer_4,verify';
const SETS_DEFAULT = 'SLH-DSA-SHA2-128s';
const RUNS_DEFAULT = 15;
const VERIFY_RUNS_FACTOR = 10;
const WARMUP_CALLS = 3;
const JIT_WARMUP_MS = 1000;
const JIT_WARMUP_CALLS_VERIFY = 200;
const JIT_WARMUP_CALLS_SIGN = 20;
const MESSAGE_BYTES = 32;
const THREADS_MAX = 16;
const NANOSECONDS_PER_MILLISECOND = 1e6;
const SIGNER_PREFIX = 'signer_';

function fail(message) {
  console.error('node harness: ' + message);
  process.exit(1);
}

const backend = BACKENDS[process.argv[2]];
if (backend === undefined) fail('argument must be native or wasm');
const api = await import(backend.entry);
const { ParameterSet, Signer } = api;
const message = Uint8Array.from({ length: MESSAGE_BYTES }, (_, index) => index);

function environmentList(name, fallback) {
  const values = (process.env[name] ?? fallback).split(',').filter((value) => value !== '');
  if (values.length === 0) fail(name + ' is empty');
  return values;
}

function positiveInteger(name, fallback) {
  const text = process.env[name] ?? fallback;
  if (!/^[0-9]+$/.test(text) || Number(text) <= 0) fail(name + ' must be a positive integer, got ' + JSON.stringify(text));
  return Number(text);
}

// The thread count of signer_<T> or signer_all.
function signerThreads(scenario) {
  const count = scenario.slice(SIGNER_PREFIX.length);
  let threads = 0;
  if (count === 'all') threads = positiveInteger('FASTSLHDSA_BENCH_THREADS_ALL', '');
  else if (/^[0-9]+$/.test(count)) threads = Number(count);
  else fail('unknown scenario ' + JSON.stringify(scenario));
  if (threads === 0 || threads > THREADS_MAX) fail(scenario + ' needs 1..' + THREADS_MAX + ' threads, got ' + threads);
  return threads;
}

// WebAssembly has one thread: no signer_all and no signer_<T> with T > 1.
function multiThreaded(scenario) {
  return scenario === SIGNER_PREFIX + 'all' || (scenario.startsWith(SIGNER_PREFIX) && signerThreads(scenario) > 1);
}

function nowNanoseconds() {
  return process.hrtime.bigint();
}

// At least WARMUP_CALLS calls, then (JIT) at least JIT_WARMUP_MS and warmupCalls calls.
function warmUp(operation, warmupCalls) {
  const started = nowNanoseconds();
  let calls = 0;
  const minimumCalls = Math.max(WARMUP_CALLS, warmupCalls);
  while (calls < minimumCalls || Number(nowNanoseconds() - started) / NANOSECONDS_PER_MILLISECOND < JIT_WARMUP_MS) {
    operation();
    calls += 1;
  }
}

// Returns the sorted run times in milliseconds and the last result.
function measure(operation, runs, warmupCalls) {
  if (!(runs > 0)) throw new Error('runs must be positive');
  warmUp(operation, warmupCalls);
  const times = [];
  let result = null;
  for (let run = 0; run < runs; run += 1) {
    const started = nowNanoseconds();
    result = operation();
    times.push(Number(nowNanoseconds() - started) / NANOSECONDS_PER_MILLISECOND);
  }
  times.sort((a, b) => a - b);
  return { times, result };
}

function runSigning(publicKey, scenario, operation, runs) {
  const { times, result } = measure(operation, runs, JIT_WARMUP_CALLS_SIGN);
  if (!api.verify(publicKey, message, result)) fail(scenario + ': the last signature does not verify');
  return times;
}

function runScenario(parameterSet, scenario, runs) {
  const { publicKey, secretKey } = api.keygen(parameterSet);
  if (scenario === 'keygen') return measure(() => api.keygen(parameterSet), runs, JIT_WARMUP_CALLS_SIGN).times;
  if (scenario === 'sign') return runSigning(publicKey, scenario, () => api.sign(secretKey, message), runs);
  if (scenario === 'verify') {
    const signature = api.sign(secretKey, message);
    const { times } = measure(() => {
      if (!api.verify(publicKey, message, signature)) fail('verify returned false');
      return true;
    }, runs * VERIFY_RUNS_FACTOR, JIT_WARMUP_CALLS_VERIFY);
    return times;
  }
  if (!scenario.startsWith(SIGNER_PREFIX)) fail('unknown scenario ' + JSON.stringify(scenario));
  const signer = new Signer(secretKey, { threads: signerThreads(scenario), cacheLayers: backend.cacheLayers });
  try {
    return runSigning(publicKey, scenario, () => signer.sign(message), runs);
  } finally {
    signer.close();
  }
}

const scenarios = environmentList('FASTSLHDSA_BENCH_SCENARIOS', SCENARIOS_DEFAULT);
const setNames = environmentList('FASTSLHDSA_BENCH_SETS', SETS_DEFAULT);
const sets = setNames.length === 1 && setNames[0] === 'all' ? ParameterSet.values().map((set) => set.name) : setNames;
const runs = positiveInteger('FASTSLHDSA_BENCH_RUNS', String(RUNS_DEFAULT));
const header = {
  language: backend.language,
  platform: process.env.FASTSLHDSA_BENCH_PLATFORM ?? 'unknown',
  cpu: process.env.FASTSLHDSA_BENCH_CPU ?? 'unknown',
  cores: Number.parseInt(process.env.FASTSLHDSA_BENCH_CORES ?? '0', 10),
  library_commit: process.env.FASTSLHDSA_BENCH_COMMIT ?? 'unknown',
};
for (const name of sets) {
  const parameterSet = ParameterSet.fromName(name);
  for (const scenario of scenarios) {
    if (backend.singleThreaded && multiThreaded(scenario)) {
      console.error('node harness: ' + backend.language + ' is single-threaded; no result for ' + scenario);
      continue;
    }
    const times = runScenario(parameterSet, scenario, runs);
    const record = { ...header, parameter_set: name, scenario, runs: times.length,
      median_ms: times[Math.floor(times.length / 2)], min_ms: times[0] };
    process.stdout.write(JSON.stringify(record) + '\n');
  }
}
// Node.js 18 can spin forever tearing down after many WebAssembly signatures;
// exit explicitly once stdout is flushed.
process.stdout.write('', () => process.exit(0));
