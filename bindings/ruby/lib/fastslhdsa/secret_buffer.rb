# frozen_string_literal: true

module FastSLHDSA
  # Native memory holding secret bytes, off the Ruby heap so the GC never
  # copies it. Many threads may use it at once; #wipe waits for them, then
  # zeroizes and frees it. A finalizer wipes it if it is never wiped.
  # Internal: SecretKey and Signer own one.
  class SecretBuffer
    attr_reader :length

    def self.finalizer(address, length)
      proc do
        Native.zeroize(address, length)
        Fiddle.free(address)
      end
    end

    # Fills new native memory of length bytes by yielding its pointer; the
    # memory is wiped if the block raises.
    def initialize(length)
      raise InvalidArgumentError, "secret length must be positive" unless length.positive?

      @length = length
      @pointer = Fiddle::Pointer.malloc(length)
      Native.zeroize(@pointer, length)
      @lock = Mutex.new
      @idle = ConditionVariable.new
      @users = 0
      @wiped = false
      ObjectSpace.define_finalizer(self, self.class.finalizer(@pointer.to_i, length))
      begin
        yield @pointer if block_given?
      rescue Exception # rubocop:disable Lint/RescueException
        wipe
        raise
      end
    end

    # Yields the pointer; it stays valid until the block returns.
    def use
      @lock.synchronize do
        raise ClosedError, "the secret key was zeroized" if @wiped

        @users += 1
      end
      begin
        yield @pointer
      ensure
        @lock.synchronize do
          @users -= 1
          @idle.broadcast if @users.zero?
        end
      end
    end

    def wiped? = @lock.synchronize { @wiped }

    # Idempotent: zeroizes and frees the memory once no call uses it.
    def wipe
      @lock.synchronize do
        return if @wiped

        @idle.wait(@lock) while @users.positive?
        @wiped = true
        ObjectSpace.undefine_finalizer(self)
        Native.zeroize(@pointer, @length)
        Fiddle.free(@pointer.to_i)
        @pointer = nil
      end
      nil
    end

    def bytes = use { |pointer| pointer[0, @length].force_encoding(Encoding::BINARY) }

    def inspect = "#<FastSLHDSA::SecretBuffer [REDACTED]>"
    alias to_s inspect
    # Copies would share the native memory and its finalizer: refused.
    def dup = raise(TypeError, "secret memory cannot be copied")
    def clone(freeze: nil) = raise(TypeError, "secret memory cannot be copied")
  end
  private_constant :SecretBuffer
end
