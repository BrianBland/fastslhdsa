# frozen_string_literal: true

require_relative "fastslhdsa/version"
require_relative "fastslhdsa/errors"
require_relative "fastslhdsa/parameter_set"
require_relative "fastslhdsa/platform"
require_relative "fastslhdsa/native"
require_relative "fastslhdsa/secret_buffer"
require_relative "fastslhdsa/keys"
require_relative "fastslhdsa/signer"

# SLH-DSA (FIPS 205) signatures through the fastslhdsa native library.
#
#   public_key, secret_key = FastSLHDSA.keygen            # SLH-DSA-SHA2-128s
#   signature = FastSLHDSA.sign(secret_key, "message")    # hedged
#   FastSLHDSA.verify(public_key, "message", signature)   # => true
#
# Every String in and out is binary (ASCII-8BIT). Free functions are
# thread-safe and release the GVL while the library works.
module FastSLHDSA
  CONTEXT_BYTES_MAX = 255
  CACHE_LAYERS_MAX = 2
  THREADS_MAX = 16

  module_function

  # A fresh key pair from OS randomness: [PublicKey, SecretKey].
  def keygen(parameter_set = ParameterSet::DEFAULT)
    set = ParameterSet.coerce(parameter_set)
    generate(set) do |public_key, secret_key|
      Native.call(:fastslhdsa_keygen, set.native_id, public_key, set.public_key_bytes, secret_key, set.secret_key_bytes)
    end
  end

  # The key pair of seed = SK.seed || SK.prf || PK.seed (3n bytes).
  def keygen_from_seed(seed, parameter_set = ParameterSet::DEFAULT)
    set = ParameterSet.coerce(parameter_set)
    Arguments.bytes!(seed, "seed")
    Arguments.length!(seed, set.seed_bytes, "a seed", set)
    seed_buffer = SecretBuffer.new(set.seed_bytes) { |pointer| pointer[0, seed.bytesize] = seed }
    begin
      seed_buffer.use do |seed_pointer|
        generate(set) do |public_key, secret_key|
          Native.call(:fastslhdsa_keygen_from_seed, set.native_id, seed_pointer, set.seed_bytes, public_key,
                      set.public_key_bytes, secret_key, set.secret_key_bytes)
        end
      end
    ensure
      seed_buffer.wipe
    end
  end

  # Hedged signature (FIPS 205 default): fresh randomness each call.
  def sign(secret_key, message, context: "")
    sign_with(:fastslhdsa_sign, nil, secret_key, message, context)
  end

  # Deterministic signature: the same key, message and context always give
  # the same bytes.
  def sign_deterministic(secret_key, message, context: "")
    sign_with(:fastslhdsa_sign_deterministic, nil, secret_key, message, context)
  end

  # Hedged HashSLH-DSA: signs PH(message); the library computes the digest.
  def sign_prehash(secret_key, message, prehash, context: "")
    sign_with(:fastslhdsa_sign_prehash, PreHash.coerce(prehash), secret_key, message, context)
  end

  def sign_prehash_deterministic(secret_key, message, prehash, context: "")
    sign_with(:fastslhdsa_sign_prehash_deterministic, PreHash.coerce(prehash), secret_key, message, context)
  end

  # true for a valid signature, false for an invalid one (including a
  # signature String of the wrong length). Raises only for programmer
  # errors: a non-PublicKey key, an over-long context, mismatched sets.
  def verify(public_key, message, signature, context: "")
    verify_with(:fastslhdsa_verify, nil, public_key, message, signature, context)
  end

  def verify_prehash(public_key, message, signature, prehash, context: "")
    verify_with(:fastslhdsa_verify_prehash, PreHash.coerce(prehash), public_key, message, signature, context)
  end

  # Version of the loaded native library.
  def library_version = Native.call(:fastslhdsa_version).to_s

  # The SHA-256 code path the library picked for this CPU.
  def cpu_variant = Native.call(:fastslhdsa_cpu_variant).to_s

  # Path of the loaded native library.
  def library_path = Native::LIBRARY_PATH

  # The library's English message for a status code.
  def status_string(status)
    raise TypeError, "status must be an Integer" unless status.is_a?(Integer)

    Native.status_string(status)
  end

  def generate(set)
    public_output = Native.scratch(set.public_key_bytes)
    secret = SecretBuffer.new(set.secret_key_bytes) do |secret_pointer|
      Native.check!(yield(public_output, secret_pointer))
    end
    public_key = PublicKey.new(public_output[0, set.public_key_bytes], set)
    [public_key, SecretKey.send(:adopt, set, secret, public_key)]
  ensure
    public_output&.call_free
  end

  def secret_key!(secret_key)
    return secret_key if secret_key.is_a?(SecretKey)

    raise TypeError, "secret_key must be a FastSLHDSA::SecretKey, not #{secret_key.class} " \
                     "(wrap bytes with FastSLHDSA::SecretKey.new(bytes, parameter_set))"
  end

  def sign_with(function, prehash, secret_key, message, context)
    secret_key!(secret_key)
    Arguments.bytes!(message, "message")
    Arguments.context!(context)
    set = secret_key.parameter_set
    bytes = secret_key.with_native do |key, key_length|
      Native.with_bytes(message) do |message_pointer, message_length|
        Native.with_bytes(context) do |context_pointer, context_length|
          Native.with_signature_output(set.signature_bytes) do |output, capacity, output_length|
            leading = prehash.nil? ? [set.native_id] : [set.native_id, prehash.native_id]
            Native.call(function, *leading, key, key_length, message_pointer, message_length, context_pointer,
                        context_length, output, capacity, output_length)
          end
        end
      end
    end
    Signature.new(bytes, set)
  end

  def signature_bytes!(signature, set)
    case signature
    when Signature
      Arguments.same_set!(signature.parameter_set, set)
      signature.to_bytes
    when String then signature
    else raise TypeError, "signature must be a FastSLHDSA::Signature or a String, not #{signature.class}"
    end
  end

  def verify_with(function, prehash, public_key, message, signature, context)
    unless public_key.is_a?(PublicKey)
      raise TypeError, "public_key must be a FastSLHDSA::PublicKey, not #{public_key.class}"
    end

    set = public_key.parameter_set
    signature = signature_bytes!(signature, set)
    Arguments.bytes!(message, "message")
    Arguments.context!(context)
    status = Native.with_bytes(public_key.to_bytes) do |key, key_length|
      Native.with_bytes(message) do |message_pointer, message_length|
        Native.with_bytes(context) do |context_pointer, context_length|
          Native.with_bytes(signature) do |signature_pointer, signature_length|
            leading = prehash.nil? ? [set.native_id] : [set.native_id, prehash.native_id]
            Native.call(function, *leading, key, key_length, message_pointer, message_length, context_pointer,
                        context_length, signature_pointer, signature_length)
          end
        end
      end
    end
    return true if status == Native::OK
    return false if status == Native::ERR_INVALID_SIGNATURE

    Native.check!(status)
  end
  private_class_method :generate, :secret_key!, :sign_with, :signature_bytes!, :verify_with
end
