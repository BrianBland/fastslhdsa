# frozen_string_literal: true

require_relative "test_helper"

class MisuseTest < Minitest::Test
  MESSAGE = "message".b

  def setup
    @public_key, @secret_key = FastSLHDSA.keygen(:sha2_128f)
    @signature = FastSLHDSA.sign(@secret_key, MESSAGE, context: "ctx")
  end

  def test_wrong_lengths_raise_length_error
    assert_raises(FastSLHDSA::LengthError) { FastSLHDSA::PublicKey.new("\0" * 31) }
    assert_raises(FastSLHDSA::LengthError) { FastSLHDSA::PublicKey.new(@public_key.to_bytes, :sha2_192f) }
    assert_raises(FastSLHDSA::LengthError) { FastSLHDSA::SecretKey.new("\0" * 63) }
    assert_raises(FastSLHDSA::LengthError) { FastSLHDSA::Signature.new("\0" * 100) }
    assert_raises(FastSLHDSA::LengthError) { FastSLHDSA.keygen_from_seed("\0" * 47) }
    error = assert_raises(FastSLHDSA::LengthError) { FastSLHDSA::SecretKey.new("") }
    assert_kind_of FastSLHDSA::InvalidArgumentError, error
    assert_kind_of FastSLHDSA::Error, error
  end

  def test_inconsistent_secret_key_raises_invalid_key_error
    bytes = @secret_key.to_bytes.dup
    bytes.setbyte(bytes.bytesize - 1, bytes.getbyte(bytes.bytesize - 1) ^ 1)
    error = assert_raises(FastSLHDSA::InvalidKeyError) { FastSLHDSA::SecretKey.new(bytes, :sha2_128f) }
    assert_equal(-6, error.status)
    assert_includes error.message, FastSLHDSA.status_string(-6)
  end

  def test_swapped_and_raw_key_types_raise_type_error
    assert_raises(TypeError) { FastSLHDSA.verify(@secret_key, MESSAGE, @signature) }
    assert_raises(TypeError) { FastSLHDSA.verify(@public_key.to_bytes, MESSAGE, @signature) }
    assert_raises(TypeError) { FastSLHDSA.sign(@public_key, MESSAGE) }
    assert_raises(TypeError) { FastSLHDSA.sign(@secret_key.to_bytes, MESSAGE) }
    assert_raises(TypeError) { FastSLHDSA::Signer.new(@public_key) }
    assert_raises(TypeError) { FastSLHDSA.sign(@secret_key, 42) }
    assert_raises(TypeError) { FastSLHDSA.verify(@public_key, MESSAGE, 42) }
    assert_raises(TypeError) { FastSLHDSA.sign(@secret_key, MESSAGE, context: :ctx) }
  end

  def test_integers_are_not_enums
    assert_raises(TypeError) { FastSLHDSA.keygen(1) }
    assert_raises(TypeError) { FastSLHDSA::PublicKey.new(@public_key.to_bytes, 2) }
    assert_raises(TypeError) { FastSLHDSA.sign_prehash(@secret_key, MESSAGE, 1) }
    assert_raises(TypeError) { FastSLHDSA.keygen("SLH-DSA-SHA2-128s") }
    assert_raises(FastSLHDSA::InvalidArgumentError) { FastSLHDSA.keygen(:sha2_128x) }
    assert_raises(FastSLHDSA::InvalidArgumentError) { FastSLHDSA.sign_prehash(@secret_key, MESSAGE, :md5) }
    assert_raises(NoMethodError) { FastSLHDSA::ParameterSet.new(:x, 1, "x", 16, 1) }
  end

  def test_over_long_context
    context = "c" * (FastSLHDSA::CONTEXT_BYTES_MAX + 1)
    assert_raises(FastSLHDSA::ContextTooLongError) { FastSLHDSA.sign(@secret_key, MESSAGE, context: context) }
    assert_raises(FastSLHDSA::ContextTooLongError) { FastSLHDSA.verify(@public_key, MESSAGE, @signature, context: context) }
    FastSLHDSA::Signer.open(@secret_key, threads: 1, cache_layers: 0) do |signer|
      assert_raises(FastSLHDSA::ContextTooLongError) { signer.sign(MESSAGE, context: context) }
    end
  end

  def test_tampering_returns_false
    assert FastSLHDSA.verify(@public_key, MESSAGE, @signature, context: "ctx")
    refute FastSLHDSA.verify(@public_key, "messagf", @signature, context: "ctx")
    refute FastSLHDSA.verify(@public_key, MESSAGE, @signature, context: "ctY")
    refute FastSLHDSA.verify(@public_key, MESSAGE, @signature)
    tampered = @signature.to_bytes.dup
    tampered.setbyte(100, tampered.getbyte(100) ^ 0x80)
    refute FastSLHDSA.verify(@public_key, MESSAGE, tampered, context: "ctx")
    other_public_key, = FastSLHDSA.keygen(:sha2_128f)
    refute FastSLHDSA.verify(other_public_key, MESSAGE, @signature, context: "ctx")
  end

  def test_wrong_length_signature_string_returns_false
    bytes = @signature.to_bytes
    refute FastSLHDSA.verify(@public_key, MESSAGE, bytes[0..-2], context: "ctx")
    refute FastSLHDSA.verify(@public_key, MESSAGE, "#{bytes}\0", context: "ctx")
    refute FastSLHDSA.verify(@public_key, MESSAGE, "", context: "ctx")
  end

  def test_signature_of_another_parameter_set_raises
    _, other_secret_key = FastSLHDSA.keygen(:shake_128f)
    other = FastSLHDSA.sign(other_secret_key, MESSAGE)
    assert_raises(FastSLHDSA::ParameterSetMismatchError) { FastSLHDSA.verify(@public_key, MESSAGE, other) }
  end

  def test_secret_key_is_redacted_and_not_serializable
    secret_hex = @secret_key.to_bytes.unpack1("H*")
    [@secret_key.inspect, @secret_key.to_s, [@secret_key].inspect, { key: @secret_key }.to_s].each do |text|
      assert_includes text, "REDACTED"
      refute_includes text, secret_hex
      refute_includes text, secret_hex[0, 16]
    end
    require "pp"
    refute_includes PP.pp(@secret_key, +""), secret_hex[0, 16]
    assert_raises(TypeError) { @secret_key.to_json }
    assert_raises(TypeError) { JSON.generate([@secret_key]) }
    assert_raises(TypeError) { Marshal.dump(@secret_key) }
    assert_raises(TypeError) { @secret_key.dup }
    assert_raises(TypeError) { @secret_key.clone }
    FastSLHDSA::Signer.open(@secret_key, threads: 1, cache_layers: 0) do |signer|
      assert_includes signer.inspect, "REDACTED"
      refute_includes signer.inspect, secret_hex[0, 16]
    end
  end

  def test_zeroize_then_use_raises_closed_error
    public_key, secret_key = FastSLHDSA.keygen(:sha2_128f)
    signer = FastSLHDSA::Signer.new(secret_key, threads: 1, cache_layers: 0)
    secret_key.zeroize!
    secret_key.zeroize!
    assert secret_key.zeroized?
    assert secret_key.frozen?
    assert_raises(FastSLHDSA::ClosedError) { FastSLHDSA.sign(secret_key, MESSAGE) }
    assert_raises(FastSLHDSA::ClosedError) { secret_key.to_bytes }
    assert_raises(FastSLHDSA::ClosedError) { FastSLHDSA::Signer.new(secret_key) }
    assert FastSLHDSA.verify(public_key, MESSAGE, signer.sign(MESSAGE)), "a signer holds its own copy"
    signer.close
  end

  def test_use_after_close_raises_closed_error
    signer = FastSLHDSA::Signer.new(@secret_key, threads: 1, cache_layers: 0)
    signer.close
    signer.close
    assert_raises(FastSLHDSA::ClosedError) { signer.sign(MESSAGE) }
    assert_raises(FastSLHDSA::ClosedError) { signer.sign_deterministic(MESSAGE) }
    assert_raises(FastSLHDSA::ClosedError) { signer.sign_prehash(MESSAGE, :sha2_256) }
    assert_equal @public_key, signer.public_key
  end

  def test_block_form_closes_on_exception
    captured = nil
    assert_raises(RuntimeError) do
      FastSLHDSA::Signer.open(@secret_key, threads: 1, cache_layers: 0) do |signer|
        captured = signer
        raise "boom"
      end
    end
    assert captured.closed?
  end

  def test_signer_argument_checks
    assert_raises(FastSLHDSA::ThreadCountError) { FastSLHDSA::Signer.new(@secret_key, threads: 17) }
    assert_raises(FastSLHDSA::ThreadCountError) { FastSLHDSA::Signer.new(@secret_key, threads: -1) }
    assert_raises(FastSLHDSA::InvalidArgumentError) { FastSLHDSA::Signer.new(@secret_key, cache_layers: 3) }
    assert_raises(TypeError) { FastSLHDSA::Signer.new(@secret_key, threads: "4") }
    signer = FastSLHDSA::Signer.new(@secret_key, threads: 1, cache_layers: 0)
    assert_raises(TypeError) { signer.dup }
    assert_raises(TypeError) { signer.clone }
    signer.close
  end

  def test_concurrent_use_of_one_signer_is_serialised
    public_key, secret_key = FastSLHDSA.keygen
    FastSLHDSA::Signer.open(secret_key, threads: 2) do |signer|
      results = Array.new(4) { |index| Thread.new { signer.sign("message #{index}") } }.map(&:value)
      results.each_with_index { |signature, index| assert FastSLHDSA.verify(public_key, "message #{index}", signature) }
    end
  end

  def test_close_waits_for_a_signature_in_progress
    public_key, secret_key = FastSLHDSA.keygen
    signer = FastSLHDSA::Signer.new(secret_key, threads: 1, cache_layers: 0)
    worker = Thread.new { signer.sign(MESSAGE) }
    sleep 0.05
    signer.close
    assert FastSLHDSA.verify(public_key, MESSAGE, worker.value)
  end

  def test_concurrent_one_shot_signing_and_zeroize
    public_key, secret_key = FastSLHDSA.keygen(:sha2_128f)
    workers = Array.new(4) { Thread.new { FastSLHDSA.sign(secret_key, MESSAGE) } }
    Thread.pass
    secret_key.zeroize!
    workers.each do |worker|
      assert FastSLHDSA.verify(public_key, MESSAGE, worker.value)
    rescue FastSLHDSA::ClosedError
      pass
    end
  end

  def test_native_calls_release_the_gvl
    _, secret_key = FastSLHDSA.keygen
    ticks = 0
    running = true
    counter = Thread.new { ticks += 1 while running }
    started = Process.clock_gettime(Process::CLOCK_MONOTONIC)
    3.times { FastSLHDSA.sign(secret_key, MESSAGE) }
    elapsed = Process.clock_gettime(Process::CLOCK_MONOTONIC) - started
    running = false
    counter.join
    assert_operator ticks, :>, 10_000, "another Ruby thread ran only #{ticks} steps during #{elapsed.round(3)} s of signing"
  end

  def test_every_status_maps_to_a_typed_error
    expected = {
      -1 => FastSLHDSA::InvalidSignatureError, -2 => FastSLHDSA::InvalidArgumentError,
      -3 => FastSLHDSA::LengthError, -4 => FastSLHDSA::InvalidArgumentError,
      -5 => FastSLHDSA::ContextTooLongError, -6 => FastSLHDSA::InvalidKeyError,
      -7 => FastSLHDSA::FaultDetectedError, -8 => FastSLHDSA::CacheMismatchError,
      -9 => FastSLHDSA::RandomUnavailableError, -10 => FastSLHDSA::InvalidArgumentError,
      -11 => FastSLHDSA::BusyError, -12 => FastSLHDSA::AbiMismatchError, -13 => FastSLHDSA::ClosedError,
      -14 => FastSLHDSA::InvalidArgumentError, -15 => FastSLHDSA::ThreadCountError,
      -16 => FastSLHDSA::ThreadStartError
    }
    native = FastSLHDSA.const_get(:Native)
    expected.each do |status, klass|
      error = assert_raises(klass) { native.check!(status) }
      assert_instance_of klass, error
      assert_equal status, error.status
      assert_includes error.message, FastSLHDSA.status_string(status)
    end
    assert_nil native.check!(0)
    assert_kind_of FastSLHDSA::FaultDetectedError, FastSLHDSA::CacheMismatchError.new
  end
end
