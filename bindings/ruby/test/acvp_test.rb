# frozen_string_literal: true

require_relative "test_helper"

# NIST ACVP vectors (vectors/acvp) through the binding. The external
# interface is what the binding exposes: pure and pre-hash signing with a
# context. Hedged vectors fix their randomness, which the library draws
# itself, so for them the expected signature is verified instead.
class ACVPTest < Minitest::Test
  include TestSupport

  SIGGEN_SETS = FastSLHDSA::ParameterSet.all.select do |set|
    TestSupport::ALL_SIGGEN || [:sha2_128s, :shake_128s, :sha2_128f].include?(set.symbol)
  end

  FastSLHDSA::ParameterSet.all.each do |set|
    define_method("test_keygen_#{set.symbol}") { check_keygen(set) }
    define_method("test_sigver_#{set.symbol}") { check_sigver(set) }
  end
  SIGGEN_SETS.each { |set| define_method("test_siggen_#{set.symbol}") { check_siggen(set) } }

  def check_keygen(set)
    count = 0
    acvp("keyGen", set).fetch("testGroups").each do |group|
      group.fetch("tests").each do |test|
        seed = hex(test.fetch("skSeed")) + hex(test.fetch("skPrf")) + hex(test.fetch("pkSeed"))
        public_key, secret_key = FastSLHDSA.keygen_from_seed(seed, set)
        assert_equal hex(test.fetch("pk")), public_key.to_bytes, "tcId #{test["tcId"]}"
        assert_equal hex(test.fetch("sk")), secret_key.to_bytes, "tcId #{test["tcId"]}"
        assert_equal public_key, FastSLHDSA::SecretKey.new(hex(test.fetch("sk")), set).public_key
        count += 1
      end
    end
    assert_operator count, :>, 0
  end

  def external_groups(mode, set)
    acvp(mode, set).fetch("testGroups").select { |group| group.fetch("signatureInterface") == "external" }
  end

  def sign_case(set, group, test)
    secret_key = FastSLHDSA::SecretKey.new(hex(test.fetch("sk")), set)
    message = hex(test.fetch("message"))
    context = hex(test.fetch("context", ""))
    if group.fetch("preHash") == "preHash"
      prehash = FastSLHDSA::PreHash.from_name(test.fetch("hashAlg"))
      FastSLHDSA.sign_prehash_deterministic(secret_key, message, prehash, context: context)
    else
      FastSLHDSA.sign_deterministic(secret_key, message, context: context)
    end
  end

  def verify_case(set, group, test, signature)
    public_key = FastSLHDSA::PublicKey.new(hex(test.fetch("pk")), set)
    message = hex(test.fetch("message"))
    context = hex(test.fetch("context", ""))
    if group.fetch("preHash") == "preHash"
      prehash = FastSLHDSA::PreHash.from_name(test.fetch("hashAlg"))
      FastSLHDSA.verify_prehash(public_key, message, signature, prehash, context: context)
    else
      FastSLHDSA.verify(public_key, message, signature, context: context)
    end
  end

  def check_siggen(set)
    count = 0
    external_groups("sigGen", set).each do |group|
      group.fetch("tests").each do |test|
        expected = hex(test.fetch("signature"))
        if group.fetch("deterministic")
          assert_equal expected, sign_case(set, group, test).to_bytes, "#{set.name} tcId #{test["tcId"]}"
        else
          assert verify_case(set, group, test, expected), "#{set.name} tcId #{test["tcId"]}"
        end
        count += 1
      end
    end
    assert_operator count, :>, 0
  end

  def check_sigver(set)
    count = 0
    external_groups("sigVer", set).each do |group|
      group.fetch("tests").each do |test|
        result = verify_case(set, group, test, hex(test.fetch("signature")))
        assert_equal test.fetch("testPassed"), result, "#{set.name} tcId #{test["tcId"]} #{test["reason"]}"
        count += 1
      end
    end
    assert_operator count, :>, 0
  end
end
