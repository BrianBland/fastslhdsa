# frozen_string_literal: true

require "rbconfig"

module FastSLHDSA
  # Maps the running Ruby to the directory of its bundled native library.
  # Exact detection: an unknown OS, CPU or libc is an error, never a guess.
  module Platform
    LIBRARY_FILES = { "linux" => "libfastslhdsa.so", "macos" => "libfastslhdsa.dylib",
                      "windows" => "fastslhdsa.dll" }.freeze
    CPUS = { "x86_64" => "x86_64", "amd64" => "x86_64", "x64" => "x86_64",
             "aarch64" => "aarch64", "arm64" => "aarch64" }.freeze
    # Release targets of the native library (zig-out/dist/<target>/).
    TARGETS = %w[
      x86_64-linux-gnu x86_64-linux-musl aarch64-linux-gnu aarch64-linux-musl
      x86_64-macos aarch64-macos x86_64-windows-gnu aarch64-windows-gnu
    ].freeze
    # Explicit override: the path of a native library to load instead of the
    # bundled one (development, or a platform without a bundled library).
    LIBRARY_PATH_VARIABLE = "FASTSLHDSA_LIBRARY_PATH"
    NATIVE_DIRECTORY = File.expand_path("native", __dir__)

    module_function

    def os(host_os = RbConfig::CONFIG["host_os"])
      case host_os
      when /linux/ then "linux"
      when /darwin/ then "macos"
      when /mingw|mswin/ then "windows"
      end
    end

    def cpu(host_cpu = RbConfig::CONFIG["host_cpu"])
      CPUS[host_cpu.to_s.downcase]
    end

    def libc(platform = RUBY_PLATFORM, host_os = RbConfig::CONFIG["host_os"])
      "#{platform} #{host_os}".include?("musl") ? "musl" : "gnu"
    end

    # The dist target name of the running Ruby, or nil when unsupported.
    def target(host_os: RbConfig::CONFIG["host_os"], host_cpu: RbConfig::CONFIG["host_cpu"], platform: RUBY_PLATFORM)
      system = os(host_os)
      arch = cpu(host_cpu)
      return nil if system.nil? || arch.nil?

      name = case system
             when "linux" then "#{arch}-linux-#{libc(platform, host_os)}"
             when "macos" then "#{arch}-macos"
             else "#{arch}-windows-gnu"
             end
      TARGETS.include?(name) ? name : nil
    end

    # The shared library of target inside a dist tree laid out like
    # zig-out/dist/<target>/{lib,bin,include}, or nil.
    def dist_library(dist_directory, target)
      file = LIBRARY_FILES.fetch(target.split("-")[1])
      %w[lib bin].map { |directory| File.join(dist_directory, target, directory, file) }.find { |path| File.file?(path) }
    end

    # Absolute path of the library to load; raises when none fits.
    def library_path
      override = ENV.fetch(LIBRARY_PATH_VARIABLE, "")
      return File.expand_path(override) unless override.empty?

      name = target
      if name.nil?
        raise UnsupportedPlatformError, "fastslhdsa has no native library for #{RUBY_PLATFORM} " \
                                        "(host_os=#{RbConfig::CONFIG["host_os"]}, host_cpu=#{RbConfig::CONFIG["host_cpu"]}); " \
                                        "supported: #{TARGETS.join(", ")}. Set #{LIBRARY_PATH_VARIABLE} to a " \
                                        "library built with `zig build lib` to use your own."
      end
      path = File.join(NATIVE_DIRECTORY, name, LIBRARY_FILES.fetch(os))
      return path if File.file?(path)

      bundled = Dir.exist?(NATIVE_DIRECTORY) ? Dir.children(NATIVE_DIRECTORY).sort : []
      raise UnsupportedPlatformError, "this fastslhdsa gem has no native library for #{name} (it bundles: " \
                                      "#{bundled.empty? ? "none" : bundled.join(", ")}); install the gem for " \
                                      "your platform or set #{LIBRARY_PATH_VARIABLE}"
    end
  end
end
