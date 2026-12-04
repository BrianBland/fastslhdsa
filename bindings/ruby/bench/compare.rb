# frozen_string_literal: true

# Interleaved A/B of the C API (bench/c_bench) and the Ruby binding: for each
# operation, alternate the two for ROUNDS rounds and report the median and
# minimum of the per-round medians. Single-thread operations are pinned to
# one CPU with taskset when it exists.
# Usage: ruby bench/compare.rb <c_bench binary> [rounds] [op,op,...]

c_bench = File.expand_path(ARGV.fetch(0))
rounds = Integer(ARGV.fetch(1, "9"))
ruby_bench = [RbConfig.ruby, "-I", File.expand_path("../lib", __dir__), File.expand_path("bench.rb", __dir__)]
pin = system("command -v taskset >/dev/null") ? %w[taskset -c 2] : []
operations = { "sign" => [8, true], "signer1" => [8, true], "signer4" => [16, false], "verify" => [200, true] }
operations = operations.slice(*ARGV[2].split(",")) if ARGV[2]

def run(command)
  output = IO.popen(command, &:read)
  raise "#{command.join(" ")} failed" unless $?.success?

  output.split.map(&:to_f)
end

def median(values) = values.sort[values.size / 2]

puts "load average: #{File.read("/proc/loadavg").split[0, 3].join(" ")}" if File.exist?("/proc/loadavg")
operations.each do |operation, (iterations, pinned)|
  prefix = pinned ? pin : []
  c_results = []
  ruby_results = []
  rounds.times do
    c_results << run([*prefix, c_bench, operation, iterations.to_s])
    ruby_results << run([*prefix, *ruby_bench, operation, iterations.to_s])
  end
  c_median = median(c_results.map(&:first))
  ruby_median = median(ruby_results.map(&:first))
  c_min = c_results.map(&:last).min
  ruby_min = ruby_results.map(&:last).min
  puts format("%-8s C median %9.1f us min %9.1f | Ruby median %9.1f us min %9.1f | overhead median %+.2f%% min %+.2f%%",
              operation, c_median, c_min, ruby_median, ruby_min, 100.0 * (ruby_median / c_median - 1),
              100.0 * (ruby_min / c_min - 1))
end
