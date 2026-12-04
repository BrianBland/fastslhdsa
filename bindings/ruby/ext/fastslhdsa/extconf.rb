# frozen_string_literal: true

# Builds the native library for a git install (Bundler `git:` + `glob:`) or
# a source checkout: runs `zig build dist-<target>` in the repository root
# and copies the shared library into lib/fastslhdsa/native/<target>/. Needs
# Zig (the version in build.zig.zon) as `zig` on PATH or in $ZIG. A platform
# gem that already bundles the library skips the build. Nothing is
# downloaded. Writes an empty Makefile: there is no Ruby C extension.

require "fileutils"
require "open3"
require "rbconfig"
require "tmpdir"

ROOT = File.expand_path("../../../..", __dir__)
GEM_ROOT = File.expand_path("../..", __dir__)

module FastSLHDSA
  class Error < StandardError; end
  class LibraryError < Error; end
  class UnsupportedPlatformError < LibraryError; end
end
require File.join(GEM_ROOT, "lib", "fastslhdsa", "platform")

def fail_build(message)
  warn "fastslhdsa: #{message}"
  abort "fastslhdsa: native library build failed"
end

def write_makefile
  File.write("Makefile", "all:\n\ninstall:\n\nclean:\n\n")
end

def find_zig
  explicit = ENV.fetch("ZIG", "")
  return explicit unless explicit.empty?

  names = RbConfig::CONFIG["host_os"].match?(/mingw|mswin/) ? %w[zig.exe zig] : %w[zig]
  ENV.fetch("PATH", "").split(File::PATH_SEPARATOR).each do |directory|
    names.each do |name|
      candidate = File.join(directory, name)
      return candidate if File.file?(candidate) && File.executable?(candidate)
    end
  end
  nil
end

def minimum_zig_version
  File.read(File.join(ROOT, "build.zig.zon"))[/minimum_zig_version\s*=\s*"([^"]+)"/, 1] ||
    fail_build("build.zig.zon has no minimum_zig_version")
end

def check_zig_version(zig)
  output, status = Open3.capture2e(zig, "version")
  fail_build("`#{zig} version` failed: #{output.strip}") unless status.success?
  found = output.strip
  required = minimum_zig_version
  return if Gem::Version.new(found.sub(/[-+].*/, "")) >= Gem::Version.new(required)

  fail_build("Zig #{found} at #{zig} is too old; fastslhdsa needs Zig #{required} or newer (https://ziglang.org/download/)")
end

def build_library(target, destination)
  unless File.file?(File.join(ROOT, "build.zig"))
    fail_build("no native library for #{target} is bundled and the Zig sources are not at #{ROOT}; " \
               "install from the git repository (see bindings/ruby/README.md) or a platform gem")
  end
  zig = find_zig || fail_build("Zig #{minimum_zig_version} is needed to build the native library: put `zig` on PATH " \
                               "or set ZIG=/path/to/zig (https://ziglang.org/download/)")
  check_zig_version(zig)
  Dir.mktmpdir("fastslhdsa-zig") do |prefix|
    command = [zig, "build", "dist-#{target}", "--prefix", prefix]
    warn "fastslhdsa: building the native library: #{command.join(" ")} (in #{ROOT})"
    output, status = Open3.capture2e(*command, chdir: ROOT)
    fail_build("`#{command.join(" ")}` failed:\n#{output}") unless status.success?
    library = FastSLHDSA::Platform.dist_library(File.join(prefix, "dist"), target)
    fail_build("zig build produced no #{File.basename(destination)} for #{target} under #{prefix}") if library.nil?
    FileUtils.mkdir_p(File.dirname(destination))
    FileUtils.cp(library, destination)
  end
end

target = FastSLHDSA::Platform.target
if target.nil?
  fail_build("unsupported platform #{RUBY_PLATFORM}; supported: #{FastSLHDSA::Platform::TARGETS.join(", ")}")
end
destination = File.join(GEM_ROOT, "lib", "fastslhdsa", "native", target, FastSLHDSA::Platform::LIBRARY_FILES.fetch(FastSLHDSA::Platform.os))
if File.file?(destination) && ENV["FASTSLHDSA_REBUILD"].to_s.empty?
  warn "fastslhdsa: using the bundled native library #{destination}"
else
  build_library(target, destination)
  warn "fastslhdsa: installed #{destination}"
end
write_makefile
