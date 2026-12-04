# frozen_string_literal: true

require_relative "test_helper"

class PlatformTest < Minitest::Test
  PLATFORM = FastSLHDSA.const_get(:Platform)

  def test_exact_targets
    {
      ["linux-gnu", "x86_64", "x86_64-linux"] => "x86_64-linux-gnu",
      ["linux-musl", "x86_64", "x86_64-linux-musl"] => "x86_64-linux-musl",
      ["linux", "aarch64", "aarch64-linux"] => "aarch64-linux-gnu",
      ["linux-musl", "aarch64", "aarch64-linux-musl"] => "aarch64-linux-musl",
      ["darwin23", "arm64", "arm64-darwin23"] => "aarch64-macos",
      ["darwin22", "x86_64", "x86_64-darwin22"] => "x86_64-macos",
      ["mingw32", "x64", "x64-mingw-ucrt"] => "x86_64-windows-gnu",
      ["mingw32", "aarch64", "aarch64-mingw-ucrt"] => "aarch64-windows-gnu",
      ["linux", "i686", "i686-linux"] => nil,
      ["linux", "riscv64", "riscv64-linux"] => nil,
      ["freebsd14", "x86_64", "x86_64-freebsd14"] => nil
    }.each do |(host_os, host_cpu, platform), expected|
      actual = PLATFORM.target(host_os: host_os, host_cpu: host_cpu, platform: platform)
      expected.nil? ? assert_nil(actual) : assert_equal(expected, actual)
    end
  end

  def test_this_host_is_supported
    refute_nil PLATFORM.target
  end
end
