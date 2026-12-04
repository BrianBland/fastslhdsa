# frozen_string_literal: true

require "json"
require "minitest/autorun"
require "fastslhdsa"

expected_root = ENV.fetch("FASTSLHDSA_EXPECT_INSTALLED_UNDER", "")
unless expected_root.empty?
  loaded = $LOADED_FEATURES.find { |path| path.end_with?("/fastslhdsa.rb") }
  unless loaded&.start_with?(File.realpath(expected_root)) || loaded&.start_with?(expected_root)
    abort "fastslhdsa was loaded from #{loaded.inspect}, not from the installed package under #{expected_root}"
  end
end

module TestSupport
  VECTORS = File.expand_path(ENV.fetch("FASTSLHDSA_VECTORS", File.join(__dir__, "..", "..", "..", "vectors")))
  ALL_SIGGEN = !ENV.fetch("FASTSLHDSA_ACVP_ALL", "").empty?

  module_function

  def hex(text) = [text].pack("H*")

  def acvp(mode, set)
    path = File.join(VECTORS, "acvp", mode, "#{set.name}.json")
    raise "missing ACVP vectors #{path}; set FASTSLHDSA_VECTORS to the repository's vectors/ directory" unless File.file?(path)

    JSON.parse(File.read(path))
  end

  def fast_set?(set) = set.name.end_with?("f")
end
