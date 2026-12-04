# frozen_string_literal: true

require_relative "test_helper"

# Conformance vectors from the Lean FIPS 205 specification
# (vectors/formal/<parameter set>.json, format in vectors/formal/README.md)
# through the public API: keygen from seeds, deterministic signature bytes,
# hedged signatures by verification, every verification verdict and the
# context-length error. The internal interface (Algorithm 19/20) has no
# public API and is skipped.
class FormalTest < Minitest::Test
  include TestSupport

  DIRECTORY = File.join(TestSupport::VECTORS, "formal")
  FILES = Dir.glob(File.join(DIRECTORY, "*.json")).sort

  def test_vectors_are_present
    skip "no conformance vectors under #{DIRECTORY}" if FILES.empty?
    assert_operator FILES.size, :>, 0
  end

  FILES.each do |path|
    name = File.basename(path, ".json")
    define_method("test_formal_#{name.downcase.tr("-", "_")}") { check_file(path) }
  end

  def check_file(path)
    vectors = JSON.parse(File.read(path))
    set = FastSLHDSA::ParameterSet.from_name(vectors.fetch("parameterSet"))
    secret_key = check_keygen(set, vectors.fetch("keyGen"))
    signatures = check_siggen(set, secret_key, vectors.fetch("sigGen"))
    check_sigver(set, vectors.fetch("sigVer"), signatures)
  end

  def check_keygen(set, cases)
    keys = cases.map do |test|
      seed = hex(test.fetch("skSeed")) + hex(test.fetch("skPrf")) + hex(test.fetch("pkSeed"))
      public_key, secret_key = FastSLHDSA.keygen_from_seed(seed, set)
      assert_equal hex(test.fetch("pk")), public_key.to_bytes, "#{set.name} keyGen #{test["tcId"]}"
      assert_equal hex(test.fetch("sk")), secret_key.to_bytes, "#{set.name} keyGen #{test["tcId"]}"
      secret_key
    end
    keys.first
  end

  def prehash_of(test) = FastSLHDSA::PreHash.from_name(test.fetch("preHash"))

  def sign_case(secret_key, test, message, context)
    if test.fetch("interface") == "prehash"
      FastSLHDSA.sign_prehash_deterministic(secret_key, message, prehash_of(test), context: context)
    else
      FastSLHDSA.sign_deterministic(secret_key, message, context: context)
    end
  end

  def verify_case(public_key, test, message, signature, context)
    if test.fetch("interface") == "prehash"
      FastSLHDSA.verify_prehash(public_key, message, signature, prehash_of(test), context: context)
    else
      FastSLHDSA.verify(public_key, message, signature, context: context)
    end
  end

  def check_siggen(set, secret_key, cases)
    signatures = {}
    cases.each do |test|
      next if test.fetch("interface") == "internal"

      label = "#{set.name} sigGen #{test["tcId"]}"
      message = hex(test.fetch("message"))
      context = hex(test.fetch("context"))
      if test["error"]
        assert_equal "context_too_long", test["error"], label
        assert_raises(FastSLHDSA::ContextTooLongError, label) { sign_case(secret_key, test, message, context) }
        next
      end
      expected = hex(test.fetch("signature"))
      if test["randomness"].nil?
        assert_equal expected, sign_case(secret_key, test, message, context).to_bytes, label
      else
        assert verify_case(secret_key.public_key, test, message, expected, context), label
      end
      signatures[test.fetch("tcId")] = expected
    end
    signatures
  end

  def edit(signature, change)
    index = change["index"]
    case change.fetch("op")
    when "none" then signature
    when "xor01"
      edited = signature.dup
      edited.setbyte(index, edited.getbyte(index) ^ 0x01)
      edited
    when "truncate" then signature.byteslice(0, index)
    when "append00" then "#{signature}\0".b
    else flunk "unknown signatureEdit #{change.inspect}"
    end
  end

  def check_sigver(set, cases, signatures)
    count = 0
    cases.each do |test|
      next if test.fetch("interface") == "internal"

      label = "#{set.name} sigVer #{test["tcId"]} (#{test["reason"]})"
      signature = edit(signatures.fetch(test.fetch("sigId")), test.fetch("signatureEdit"))
      public_key = FastSLHDSA::PublicKey.new(hex(test.fetch("pk")), set)
      message = hex(test.fetch("message"))
      context = hex(test.fetch("context"))
      if context.bytesize > FastSLHDSA::CONTEXT_BYTES_MAX
        refute test.fetch("valid"), label
        assert_raises(FastSLHDSA::ContextTooLongError, label) { verify_case(public_key, test, message, signature, context) }
      else
        assert_equal test.fetch("valid"), verify_case(public_key, test, message, signature, context), label
      end
      count += 1
    end
    assert_operator count, :>, 0
  end
end
