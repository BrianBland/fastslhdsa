# frozen_string_literal: true

# Times the Ruby binding as the bench/bindings harness contract says and
# prints one JSON line per (parameter set, scenario) on stdout.

require "json"
require "fastslhdsa"

LANGUAGE = "Ruby"
SCENARIOS_DEFAULT = "keygen,sign,signer_1,signer_4,verify"
SETS_DEFAULT = "SLH-DSA-SHA2-128s"
RUNS_DEFAULT = 15
VERIFY_RUNS_FACTOR = 10
WARMUP_CALLS = 3
MESSAGE_BYTES = 32
CACHE_LAYERS = 2
THREADS_MAX = 16
NANOSECONDS_PER_MILLISECOND = 1e6
SIGNER_PREFIX = "signer_"
MESSAGE = (0...MESSAGE_BYTES).to_a.pack("C*").freeze

def fail_harness(message)
  warn "ruby harness: #{message}"
  exit 1
end

def environment_list(name, default)
  values = ENV.fetch(name, default).split(",").reject(&:empty?)
  fail_harness("#{name} is empty") if values.empty?
  values
end

def positive_integer(name, default)
  text = ENV.fetch(name, default)
  fail_harness("#{name} must be a positive integer, got #{text.inspect}") unless text.match?(/\A[0-9]+\z/) && Integer(text, 10).positive?
  Integer(text, 10)
end

# The thread count of signer_<T> or signer_all.
def signer_threads(scenario)
  count = scenario.delete_prefix(SIGNER_PREFIX)
  threads = if count == "all" then positive_integer("FASTSLHDSA_BENCH_THREADS_ALL", "")
            elsif count.match?(/\A[0-9]+\z/) then Integer(count, 10)
            else fail_harness("unknown scenario #{scenario.inspect}")
            end
  fail_harness("#{scenario} needs 1..#{THREADS_MAX} threads, got #{threads}") if threads.zero? || threads > THREADS_MAX
  threads
end

def now_nanoseconds
  Process.clock_gettime(Process::CLOCK_MONOTONIC, :nanosecond)
end

# Returns the sorted run times in milliseconds and the last result.
def measure(runs, &operation)
  raise ArgumentError, "runs must be positive" unless runs.positive?

  WARMUP_CALLS.times { operation.call }
  result = nil
  times = Array.new(runs) do
    started = now_nanoseconds
    result = operation.call
    (now_nanoseconds - started) / NANOSECONDS_PER_MILLISECOND
  end
  [times.sort, result]
end

def run_signing(public_key, scenario, runs, &operation)
  times, signature = measure(runs, &operation)
  fail_harness("#{scenario}: the last signature does not verify") unless FastSLHDSA.verify(public_key, MESSAGE, signature)
  times
end

def run_scenario(parameter_set, scenario, runs)
  public_key, secret_key = FastSLHDSA.keygen(parameter_set)
  case scenario
  when "keygen" then measure(runs) { FastSLHDSA.keygen(parameter_set) }.first
  when "sign" then run_signing(public_key, scenario, runs) { FastSLHDSA.sign(secret_key, MESSAGE) }
  when "verify"
    signature = FastSLHDSA.sign(secret_key, MESSAGE)
    measure(runs * VERIFY_RUNS_FACTOR) { FastSLHDSA.verify(public_key, MESSAGE, signature) || fail_harness("verify returned false") }.first
  when /\A#{SIGNER_PREFIX}/o
    FastSLHDSA::Signer.open(secret_key, threads: signer_threads(scenario), cache_layers: CACHE_LAYERS) do |signer|
      run_signing(public_key, scenario, runs) { signer.sign(MESSAGE) }
    end
  else fail_harness("unknown scenario #{scenario.inspect}")
  end
end

scenarios = environment_list("FASTSLHDSA_BENCH_SCENARIOS", SCENARIOS_DEFAULT)
sets = environment_list("FASTSLHDSA_BENCH_SETS", SETS_DEFAULT)
sets = FastSLHDSA::ParameterSet.all.map(&:name) if sets == ["all"]
runs = positive_integer("FASTSLHDSA_BENCH_RUNS", RUNS_DEFAULT.to_s)
header = {
  "language" => LANGUAGE,
  "platform" => ENV.fetch("FASTSLHDSA_BENCH_PLATFORM", "unknown"),
  "cpu" => ENV.fetch("FASTSLHDSA_BENCH_CPU", "unknown"),
  "cores" => Integer(ENV.fetch("FASTSLHDSA_BENCH_CORES", "0"), 10),
  "library_commit" => ENV.fetch("FASTSLHDSA_BENCH_COMMIT", "unknown")
}
$stdout.sync = true
sets.each do |name|
  parameter_set = FastSLHDSA::ParameterSet.from_name(name)
  scenarios.each do |scenario|
    times = run_scenario(parameter_set, scenario, runs)
    record = header.merge("parameter_set" => name, "scenario" => scenario, "runs" => times.size,
                          "median_ms" => times[times.size / 2], "min_ms" => times.first)
    puts JSON.generate(record)
  end
end
