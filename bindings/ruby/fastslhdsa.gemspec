# frozen_string_literal: true

require_relative "lib/fastslhdsa/version"

# One gemspec for every form of the gem:
# - git installs (Bundler git: + glob:) and the source gem build the native
#   library with Zig at install time (ext/fastslhdsa/extconf.rb);
# - FASTSLHDSA_GEM_PLATFORM=<gem platform> (set by `rake gems`) makes a
#   platform gem that bundles prebuilt libraries and compiles nothing.
platform = ENV.fetch("FASTSLHDSA_GEM_PLATFORM", "")

Gem::Specification.new do |spec|
  spec.name = "fastslhdsa"
  spec.version = FastSLHDSA::VERSION
  spec.summary = "Fast SLH-DSA (FIPS 205) post-quantum signatures"
  spec.description = "Ruby bindings to fastslhdsa, a fast zero-allocation SLH-DSA (FIPS 205) library: " \
                     "all 12 parameter sets, hedged and deterministic signing, HashSLH-DSA pre-hash, " \
                     "and a multi-threaded cached Signer. Signing is always fault-hardened."
  spec.authors = ["fastslhdsa contributors"]
  # The repository has no license file yet; set it here when it gets one.
  spec.license = nil
  spec.homepage = "https://github.com/gakonst/fastslhdsa"
  spec.required_ruby_version = ">= 3.1"
  spec.metadata = {
    "source_code_uri" => "https://github.com/gakonst/fastslhdsa/tree/master/bindings/ruby",
    "rubygems_mfa_required" => "true"
  }
  spec.add_dependency "fiddle", "~> 1.1"

  spec.files = Dir.glob(%w[lib/**/*.rb sig/**/*.rbs README.md], base: __dir__)
  spec.require_paths = ["lib"]
  if platform.empty?
    spec.files += ["ext/fastslhdsa/extconf.rb"]
    spec.extensions = ["ext/fastslhdsa/extconf.rb"]
  else
    spec.platform = Gem::Platform.new(platform) unless platform == "ruby"
    spec.files += Dir.glob("lib/fastslhdsa/native/*/*", base: __dir__)
  end
end
