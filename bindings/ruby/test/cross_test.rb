# frozen_string_literal: true

require_relative "test_helper"

# The binding against the C library called directly (raw Fiddle calls of
# the C ABI, bypassing every wrapper class).
class CrossTest < Minitest::Test
  SET = FastSLHDSA::ParameterSet::SHA2_128S
  ID = 1
  MESSAGE = "cross check".b
  CONTEXT = "ctx".b

  def setup
    library = Fiddle.dlopen(FastSLHDSA.library_path)
    types = Fiddle
    @sign = Fiddle::Function.new(library["fastslhdsa_sign"], [types::TYPE_INT32_T] + ([types::TYPE_VOIDP, types::TYPE_SIZE_T] * 4) + [types::TYPE_VOIDP], types::TYPE_INT32_T)
    @sign_deterministic = Fiddle::Function.new(library["fastslhdsa_sign_deterministic"], [types::TYPE_INT32_T] + ([types::TYPE_VOIDP, types::TYPE_SIZE_T] * 4) + [types::TYPE_VOIDP], types::TYPE_INT32_T)
    @verify = Fiddle::Function.new(library["fastslhdsa_verify"], [types::TYPE_INT32_T] + ([types::TYPE_VOIDP, types::TYPE_SIZE_T] * 4), types::TYPE_INT32_T)
    @public_key, @secret_key = FastSLHDSA.keygen(SET)
  end

  def c_sign(function)
    signature = Fiddle::Pointer.malloc(SET.signature_bytes, Fiddle::RUBY_FREE)
    length = Fiddle::Pointer.malloc(Fiddle::SIZEOF_SIZE_T, Fiddle::RUBY_FREE)
    key = @secret_key.to_bytes
    status = function.call(ID, key, key.bytesize, MESSAGE, MESSAGE.bytesize, CONTEXT, CONTEXT.bytesize, signature,
                           SET.signature_bytes, length)
    assert_equal 0, status
    signature[0, SET.signature_bytes]
  end

  def c_verify(signature)
    key = @public_key.to_bytes
    @verify.call(ID, key, key.bytesize, MESSAGE, MESSAGE.bytesize, CONTEXT, CONTEXT.bytesize, signature, signature.bytesize)
  end

  def test_binding_signatures_verify_with_c
    assert_equal 0, c_verify(FastSLHDSA.sign(@secret_key, MESSAGE, context: CONTEXT).to_bytes)
    FastSLHDSA::Signer.open(@secret_key) do |signer|
      assert_equal 0, c_verify(signer.sign(MESSAGE, context: CONTEXT).to_bytes)
    end
    assert_equal(-1, c_verify(FastSLHDSA.sign(@secret_key, MESSAGE).to_bytes))
  end

  def test_c_signatures_verify_with_binding
    assert FastSLHDSA.verify(@public_key, MESSAGE, c_sign(@sign), context: CONTEXT)
    deterministic = c_sign(@sign_deterministic)
    assert_equal deterministic, FastSLHDSA.sign_deterministic(@secret_key, MESSAGE, context: CONTEXT).to_bytes
    assert FastSLHDSA.verify(@public_key, MESSAGE, deterministic, context: CONTEXT)
  end
end
