# frozen_string_literal: true

# Latency through the Ruby binding for one operation, the same work as
# bench/c_bench.c. Usage: ruby -Ilib bench/bench.rb <op> <iterations>
# (op: sign, signer1, signer4, verify); prints median and minimum in
# microseconds. Without arguments, prints all four.

require "fastslhdsa"

def measure(operation, iterations)
  message = "benchmark message 32 bytes long\0".b
  public_key, secret_key = FastSLHDSA.keygen
  signature = FastSLHDSA.sign(secret_key, message)
  threads = { "signer1" => 1, "signer4" => 4 }[operation]
  signer = threads && FastSLHDSA::Signer.new(secret_key, threads: threads, cache_layers: 2)
  work = case operation
         when "sign" then -> { FastSLHDSA.sign(secret_key, message) }
         when "verify" then -> { FastSLHDSA.verify(public_key, message, signature) || raise("verify failed") }
         else -> { signer.sign(message) }
         end
  samples = Array.new(iterations) do
    start = Process.clock_gettime(Process::CLOCK_MONOTONIC, :float_microsecond)
    work.call
    Process.clock_gettime(Process::CLOCK_MONOTONIC, :float_microsecond) - start
  end.sort
  signer&.close
  [samples[iterations / 2], samples.first]
end

if ARGV.empty?
  { "sign" => 20, "signer1" => 20, "signer4" => 40, "verify" => 400 }.each do |operation, iterations|
    median, minimum = measure(operation, iterations)
    puts format("%-8s median %9.1f us  min %9.1f us", operation, median, minimum)
  end
else
  median, minimum = measure(ARGV.fetch(0), Integer(ARGV.fetch(1)))
  puts format("%.1f %.1f", median, minimum)
end
