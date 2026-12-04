# frozen_string_literal: true

module FastSLHDSA
  # Shared argument checks.
  module Arguments
    module_function

    def bytes!(value, what)
      raise TypeError, "#{what} must be a String of bytes, not #{value.class}" unless value.is_a?(String)

      value
    end

    def length!(value, expected, what, set)
      return if value.bytesize == expected

      raise LengthError, "#{what} of #{set.name} must be #{expected} bytes, got #{value.bytesize}"
    end

    def context!(context)
      bytes!(context, "context")
      return context if context.bytesize <= CONTEXT_BYTES_MAX

      raise ContextTooLongError, "context must be at most #{CONTEXT_BYTES_MAX} bytes, got #{context.bytesize}"
    end

    def same_set!(left, right)
      return if left.equal?(right)

      raise ParameterSetMismatchError, "parameter sets differ: #{left.name} and #{right.name}"
    end
  end
  private_constant :Arguments

  # A public key: frozen, compared by value, safe to print.
  class PublicKey
    attr_reader :parameter_set

    # bytes: the 2n-byte public key (PK.seed || PK.root).
    def initialize(bytes, parameter_set = ParameterSet::DEFAULT)
      @parameter_set = ParameterSet.coerce(parameter_set)
      Arguments.bytes!(bytes, "public key")
      Arguments.length!(bytes, @parameter_set.public_key_bytes, "a public key", @parameter_set)
      @bytes = bytes.b.freeze
      freeze
    end

    def to_bytes = @bytes
    def bytesize = @bytes.bytesize
    def ==(other) = other.is_a?(PublicKey) && other.parameter_set.equal?(@parameter_set) && other.to_bytes == @bytes
    alias eql? ==
    def hash = [PublicKey, @parameter_set, @bytes].hash
    def inspect = "#<FastSLHDSA::PublicKey #{@parameter_set.name} #{@bytes.unpack1("H*")}>"
    alias to_s inspect

    # Same as FastSLHDSA.verify(self, ...).
    def verify(message, signature, context: "") = FastSLHDSA.verify(self, message, signature, context: context)
  end

  # A signature: frozen bytes of exactly the parameter set's length.
  class Signature
    attr_reader :parameter_set

    def initialize(bytes, parameter_set = ParameterSet::DEFAULT)
      @parameter_set = ParameterSet.coerce(parameter_set)
      Arguments.bytes!(bytes, "signature")
      Arguments.length!(bytes, @parameter_set.signature_bytes, "a signature", @parameter_set)
      @bytes = bytes.b.freeze
      freeze
    end

    def to_bytes = @bytes
    def bytesize = @bytes.bytesize
    def ==(other) = other.is_a?(Signature) && other.parameter_set.equal?(@parameter_set) && other.to_bytes == @bytes
    alias eql? ==
    def hash = [Signature, @parameter_set, @bytes].hash
    def inspect = "#<FastSLHDSA::Signature #{@parameter_set.name} #{@bytes.bytesize} bytes>"
    alias to_s inspect
  end

  # A secret key, validated against its PK.root on construction. Its bytes
  # live in native memory: never shown by inspect/to_s, refused by
  # to_json/Marshal/YAML, exported only by #to_bytes, wiped by #zeroize!
  # and by the garbage collector. The object itself is frozen.
  class SecretKey
    attr_reader :parameter_set, :public_key

    # bytes: the 4n-byte secret key (SK.seed || SK.prf || PK.seed || PK.root).
    # Raises LengthError or InvalidKeyError. The caller's String is not
    # wiped; prefer keeping keys as SecretKey objects.
    def initialize(bytes, parameter_set = ParameterSet::DEFAULT)
      set = ParameterSet.coerce(parameter_set)
      Arguments.bytes!(bytes, "secret key")
      Arguments.length!(bytes, set.secret_key_bytes, "a secret key", set)
      buffer = SecretBuffer.new(set.secret_key_bytes) { |pointer| pointer[0, bytes.bytesize] = bytes }
      public_key = derive_public_key(set, buffer)
      adopt(set, buffer, public_key)
    end

    # Internal: wraps a filled buffer from key generation.
    def self.adopt(set, buffer, public_key)
      key = allocate
      key.send(:adopt, set, buffer, public_key)
      key
    end
    private_class_method :adopt

    # The secret key bytes, as a new binary String. Explicit export only.
    def to_bytes = @buffer.bytes

    # Wipes the key bytes now (idempotent). Afterwards every use raises
    # ClosedError. Signers already opened from this key keep working.
    def zeroize! = @buffer.wipe

    def zeroized? = @buffer.wiped?

    def inspect = "#<FastSLHDSA::SecretKey #{@parameter_set.name} [REDACTED]>"
    alias to_s inspect
    def pretty_print(printer) = printer.text(inspect)

    def to_json(*) = raise(TypeError, "FastSLHDSA::SecretKey is not serializable; export it with #to_bytes")
    alias as_json to_json
    def marshal_dump = raise(TypeError, "FastSLHDSA::SecretKey cannot be marshalled; export it with #to_bytes")
    alias _dump marshal_dump
    def encode_with(*) = raise(TypeError, "FastSLHDSA::SecretKey cannot be dumped to YAML")
    def dup = raise(TypeError, "FastSLHDSA::SecretKey cannot be copied")
    def clone(freeze: nil) = raise(TypeError, "FastSLHDSA::SecretKey cannot be copied")

    # Internal: yields the native pointer and length while the key is live.
    def with_native(&block) = @buffer.use { |pointer| block.call(pointer, @buffer.length) }

    private

    def adopt(set, buffer, public_key)
      @parameter_set = set
      @buffer = buffer
      @public_key = public_key
      freeze
    end

    def derive_public_key(set, buffer)
      output = Native.scratch(set.public_key_bytes)
      buffer.use do |pointer|
        Native.check!(Native.call(:fastslhdsa_public_key_from_secret_key, set.native_id, pointer, set.secret_key_bytes,
                                  output, set.public_key_bytes))
      end
      PublicKey.new(output[0, set.public_key_bytes], set)
    rescue Exception # rubocop:disable Lint/RescueException
      buffer.wipe
      raise
    ensure
      output&.call_free
    end
  end
end
