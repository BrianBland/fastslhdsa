# frozen_string_literal: true

require_relative "test_helper"

class APITest < Minitest::Test
  MESSAGE = "attack at dawn".b
  CONTEXT = "fastslhdsa ruby test".b

  FastSLHDSA::ParameterSet.all.each do |set|
    define_method("test_round_trip_#{set.symbol}") { check_round_trip(set) }
  end

  def check_round_trip(set)
    public_key, secret_key = FastSLHDSA.keygen(set)
    assert_equal set.public_key_bytes, public_key.bytesize
    assert_equal set.secret_key_bytes, secret_key.to_bytes.bytesize
    assert_equal public_key, secret_key.public_key

    signature = FastSLHDSA.sign(secret_key, MESSAGE, context: CONTEXT)
    assert_equal set.signature_bytes, signature.bytesize
    assert FastSLHDSA.verify(public_key, MESSAGE, signature, context: CONTEXT)
    refute FastSLHDSA.verify(public_key, MESSAGE, signature)

    # The slow sets (s, except the default) stop after one hedged and one
    # pre-hash signature; the ACVP tests cover their exact output.
    if set.name.end_with?("s") && !set.equal?(FastSLHDSA::ParameterSet::DEFAULT)
      prehashed = FastSLHDSA.sign_prehash_deterministic(secret_key, MESSAGE, :shake_128, context: CONTEXT)
      assert FastSLHDSA.verify_prehash(public_key, MESSAGE, prehashed, :shake_128, context: CONTEXT)
      return
    end

    first = FastSLHDSA.sign_deterministic(secret_key, MESSAGE)
    assert_equal first, FastSLHDSA.sign_deterministic(secret_key, MESSAGE)
    assert FastSLHDSA.verify(public_key, MESSAGE, first)

    prehashed = FastSLHDSA.sign_prehash(secret_key, MESSAGE, :sha2_256, context: CONTEXT)
    assert FastSLHDSA.verify_prehash(public_key, MESSAGE, prehashed, :sha2_256, context: CONTEXT)
    refute FastSLHDSA.verify_prehash(public_key, MESSAGE, prehashed, :sha2_512, context: CONTEXT)
    refute FastSLHDSA.verify(public_key, MESSAGE, prehashed, context: CONTEXT)
    assert_equal FastSLHDSA.sign_prehash_deterministic(secret_key, MESSAGE, FastSLHDSA::PreHash::SHAKE_256),
                 FastSLHDSA.sign_prehash_deterministic(secret_key, MESSAGE, :shake_256)

    return unless TestSupport.fast_set?(set) || set.symbol == :sha2_128s

    FastSLHDSA::Signer.open(secret_key, threads: 2, cache_layers: 1) do |signer|
      assert_equal public_key, signer.public_key
      assert FastSLHDSA.verify(public_key, MESSAGE, signer.sign(MESSAGE, context: CONTEXT), context: CONTEXT)
      assert_equal first, signer.sign_deterministic(MESSAGE)
      assert FastSLHDSA.verify_prehash(public_key, MESSAGE, signer.sign_prehash(MESSAGE, :sha3_256), :sha3_256)
      assert_equal FastSLHDSA.sign_prehash_deterministic(secret_key, MESSAGE, :sha2_384, context: CONTEXT),
                   signer.sign_prehash_deterministic(MESSAGE, :sha2_384, context: CONTEXT)
    end
  end

  def test_default_parameter_set_is_sha2_128s
    public_key, secret_key = FastSLHDSA.keygen
    assert_same FastSLHDSA::ParameterSet::SHA2_128S, public_key.parameter_set
    assert_same FastSLHDSA::ParameterSet::SHA2_128S, secret_key.parameter_set
    assert_same FastSLHDSA::ParameterSet::SHA2_128S, FastSLHDSA::ParameterSet::DEFAULT
  end

  def test_hedged_signatures_differ_and_verify
    public_key, secret_key = FastSLHDSA.keygen(:sha2_128f)
    signatures = Array.new(3) { FastSLHDSA.sign(secret_key, MESSAGE) }
    assert_equal 3, signatures.map(&:to_bytes).uniq.size
    signatures.each { |signature| assert FastSLHDSA.verify(public_key, MESSAGE, signature) }
    FastSLHDSA::Signer.open(secret_key, threads: 1, cache_layers: 0) do |signer|
      assert signer.sign(MESSAGE) != signer.sign(MESSAGE)
    end
  end

  def test_outputs_are_frozen_binary_strings
    public_key, secret_key = FastSLHDSA.keygen(:sha2_128f)
    signature = FastSLHDSA.sign(secret_key, "héllo")
    [public_key.to_bytes, signature.to_bytes, secret_key.to_bytes].each do |bytes|
      assert_equal Encoding::BINARY, bytes.encoding
    end
    assert public_key.frozen?
    assert signature.frozen?
    assert secret_key.frozen?
    assert public_key.to_bytes.frozen?
    assert FastSLHDSA.verify(public_key, "héllo".b, signature), "messages are their bytes, whatever the encoding"
  end

  def test_empty_message_and_maximum_context
    public_key, secret_key = FastSLHDSA.keygen(:sha2_128f)
    context = "c".b * FastSLHDSA::CONTEXT_BYTES_MAX
    signature = FastSLHDSA.sign(secret_key, "", context: context)
    assert FastSLHDSA.verify(public_key, "", signature, context: context)
    refute FastSLHDSA.verify(public_key, "x", signature, context: context)
  end

  def test_keys_round_trip_through_bytes
    public_key, secret_key = FastSLHDSA.keygen(:shake_128f)
    restored = FastSLHDSA::SecretKey.new(secret_key.to_bytes, :shake_128f)
    assert_equal public_key, restored.public_key
    assert_equal public_key, FastSLHDSA::PublicKey.new(public_key.to_bytes, FastSLHDSA::ParameterSet::SHAKE_128F)
    signature = FastSLHDSA.sign(restored, MESSAGE)
    assert FastSLHDSA.verify(public_key, MESSAGE, FastSLHDSA::Signature.new(signature.to_bytes, :shake_128f))
    assert public_key.verify(MESSAGE, signature.to_bytes)
  end

  def test_parameter_set_metadata
    assert_equal 12, FastSLHDSA::ParameterSet.all.size
    assert_equal 12, FastSLHDSA::PreHash.all.size
    set = FastSLHDSA::ParameterSet.from_name("SLH-DSA-SHAKE-256f")
    assert_same FastSLHDSA::ParameterSet::SHAKE_256F, set
    assert_equal [64, 128, 96, 49_856], [set.public_key_bytes, set.secret_key_bytes, set.seed_bytes, set.signature_bytes]
    assert_equal "SLH-DSA-SHA2-128s", FastSLHDSA::ParameterSet::SHA2_128S.to_s
  end

  def test_library_metadata
    assert_equal FastSLHDSA::VERSION, FastSLHDSA.library_version
    refute_empty FastSLHDSA.cpu_variant
    assert File.file?(FastSLHDSA.library_path)
  end

  def test_signer_threads_and_cache_variants
    public_key, secret_key = FastSLHDSA.keygen
    [[1, 0], [4, 2], [0, 2]].each do |threads, cache_layers|
      FastSLHDSA::Signer.open(secret_key, threads: threads, cache_layers: cache_layers) do |signer|
        assert FastSLHDSA.verify(public_key, MESSAGE, signer.sign(MESSAGE))
      end
    end
  end

  def test_signer_without_block_is_closed_by_close
    _, secret_key = FastSLHDSA.keygen(:sha2_128f)
    signer = FastSLHDSA::Signer.open(secret_key, cache_layers: 0)
    refute signer.closed?
    signer.close
    assert signer.closed?
  end

  def test_signers_are_finalized_by_the_gc
    _, secret_key = FastSLHDSA.keygen(:sha2_128f)
    8.times { FastSLHDSA::Signer.new(secret_key, threads: 2, cache_layers: 0) }
    GC.start
    pass
  end
end
