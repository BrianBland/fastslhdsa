# frozen_string_literal: true

module FastSLHDSA
  # Repeated signing with one key: worker threads plus a verified cache of
  # the top hypertree layers (the fastest path). The secret key is validated
  # once at open. Calls on one Signer are serialised by a lock, so it is
  # safe to share between Ruby threads (one signature at a time; it signs
  # with its own threads). #close joins the threads and zeroizes all signer
  # memory; it is idempotent and also run by the garbage collector. Prefer
  # the block form, which always closes:
  #
  #   FastSLHDSA::Signer.open(secret_key) { |signer| signer.sign(message) }
  class Signer
    attr_reader :parameter_set, :public_key, :threads, :cache_layers

    # threads: 0 = min(logical CPUs, 8); 1 = no worker threads; at most 16.
    # cache_layers: 0, 1 or 2 (2 is fastest and costs about 0.7-1.3 MiB).
    def self.open(secret_key, threads: 0, cache_layers: CACHE_LAYERS_MAX)
      signer = new(secret_key, threads: threads, cache_layers: cache_layers)
      return signer unless block_given?

      begin
        yield signer
      ensure
        signer.close
      end
    end

    def self.finalizer(address)
      proc do
        Native.call(:fastslhdsa_signer_destroy, address)
        Fiddle.free(address)
      end
    end

    def initialize(secret_key, threads: 0, cache_layers: CACHE_LAYERS_MAX)
      raise TypeError, "secret_key must be a FastSLHDSA::SecretKey, not #{secret_key.class}" unless secret_key.is_a?(SecretKey)
      raise TypeError, "threads must be an Integer" unless threads.is_a?(Integer)
      raise TypeError, "cache_layers must be an Integer" unless cache_layers.is_a?(Integer)
      raise ThreadCountError, "threads must be 0..#{THREADS_MAX}, got #{threads}" unless threads.between?(0, THREADS_MAX)
      unless cache_layers.between?(0, CACHE_LAYERS_MAX)
        raise InvalidArgumentError, "cache_layers must be 0..#{CACHE_LAYERS_MAX}, got #{cache_layers}"
      end

      @parameter_set = secret_key.parameter_set
      @public_key = secret_key.public_key
      @threads = threads
      @cache_layers = cache_layers
      @lock = Mutex.new
      @memory = open_memory(secret_key)
    end

    # Hedged signature (fresh randomness each time), as FastSLHDSA.sign.
    def sign(message, context: "")
      sign_with(:fastslhdsa_signer_sign, nil, message, context)
    end

    # Deterministic signature: same message and context, same bytes.
    def sign_deterministic(message, context: "")
      sign_with(:fastslhdsa_signer_sign_deterministic, nil, message, context)
    end

    # Hedged HashSLH-DSA signature of PH(message).
    def sign_prehash(message, prehash, context: "")
      sign_with(:fastslhdsa_signer_sign_prehash, PreHash.coerce(prehash), message, context)
    end

    def sign_prehash_deterministic(message, prehash, context: "")
      sign_with(:fastslhdsa_signer_sign_prehash_deterministic, PreHash.coerce(prehash), message, context)
    end

    def closed? = @lock.synchronize { @memory.nil? }

    # Joins the worker threads and zeroizes the signer memory. Idempotent;
    # waits for a signature in progress on another thread.
    def close
      @lock.synchronize do
        return nil if @memory.nil?

        Native.check!(Native.call(:fastslhdsa_signer_destroy, @memory))
        ObjectSpace.undefine_finalizer(self)
        Fiddle.free(@memory.to_i)
        @memory = nil
      end
      nil
    end

    def inspect
      state = closed? ? "closed" : "open"
      "#<FastSLHDSA::Signer #{@parameter_set.name} #{state} threads=#{@threads} cache_layers=#{@cache_layers} [REDACTED]>"
    end
    alias to_s inspect
    def pretty_print(printer) = printer.text(inspect)
    # Copies would share the native memory (and its finalizer): refused.
    def dup = raise(TypeError, "FastSLHDSA::Signer cannot be copied")
    def clone(freeze: nil) = raise(TypeError, "FastSLHDSA::Signer cannot be copied")
    def marshal_dump = raise(TypeError, "FastSLHDSA::Signer cannot be marshalled")

    private

    def open_memory(secret_key)
      size = Native.call(:fastslhdsa_signer_size, @parameter_set.native_id, @cache_layers)
      raise InvalidArgumentError, "the library has no signer for #{@parameter_set.name}" if size.zero?

      memory = Fiddle::Pointer.malloc(size)
      status = secret_key.with_native do |key, key_length|
        Native.call(:fastslhdsa_signer_init, memory, size, @parameter_set.native_id, key, key_length, @threads,
                    @cache_layers)
      end
      if status != Native::OK
        Fiddle.free(memory.to_i)
        Native.check!(status)
      end
      ObjectSpace.define_finalizer(self, self.class.finalizer(memory.to_i))
      memory
    end

    def sign_with(function, prehash, message, context)
      Arguments.bytes!(message, "message")
      Arguments.context!(context)
      capacity = @parameter_set.signature_bytes
      bytes = @lock.synchronize do
        raise ClosedError, "the signer is closed" if @memory.nil?

        Native.with_bytes(message) do |message_pointer, message_length|
          Native.with_bytes(context) do |context_pointer, context_length|
            Native.with_signature_output(capacity) do |output, output_capacity, output_length|
              leading = prehash.nil? ? [@memory] : [@memory, prehash.native_id]
              Native.call(function, *leading, message_pointer, message_length, context_pointer, context_length,
                          output, output_capacity, output_length)
            end
          end
        end
      end
      Signature.new(bytes, @parameter_set)
    end
  end
end
