# frozen_string_literal: true

require "fiddle"

module FastSLHDSA
  # The C ABI (include/fastslhdsa.h) through Fiddle. Internal: use the
  # FastSLHDSA module and classes. Fiddle::Function releases the GVL during
  # every call, so signing runs in parallel with other Ruby threads; every
  # pointer passed is native memory (never a Ruby String's buffer), so
  # nothing the library reads or writes can be moved or freed by the GC.
  module Native
    OK = 0
    ERR_INVALID_SIGNATURE = -1
    ERR_BAD_PARAM = -2
    ERR_BAD_LENGTH = -3
    ERR_NULL_POINTER = -4
    ERR_CONTEXT_TOO_LONG = -5
    ERR_KEY_INCONSISTENT = -6
    ERR_FAULT_DETECTED = -7
    ERR_CACHE_MISMATCH = -8
    ERR_RANDOM_UNAVAILABLE = -9
    ERR_BUFFER_TOO_SMALL = -10
    ERR_BUSY = -11
    ERR_ABI_MISMATCH = -12
    ERR_BAD_HANDLE = -13
    ERR_OVERLAP = -14
    ERR_BAD_THREAD_COUNT = -15
    ERR_THREAD_START_FAILED = -16

    ERRORS = {
      ERR_INVALID_SIGNATURE => InvalidSignatureError,
      ERR_BAD_LENGTH => LengthError,
      ERR_CONTEXT_TOO_LONG => ContextTooLongError,
      ERR_KEY_INCONSISTENT => InvalidKeyError,
      ERR_FAULT_DETECTED => FaultDetectedError,
      ERR_CACHE_MISMATCH => CacheMismatchError,
      ERR_RANDOM_UNAVAILABLE => RandomUnavailableError,
      ERR_BUSY => BusyError,
      ERR_ABI_MISMATCH => AbiMismatchError,
      ERR_BAD_HANDLE => ClosedError,
      ERR_BAD_THREAD_COUNT => ThreadCountError,
      ERR_THREAD_START_FAILED => ThreadStartError
    }.freeze

    I32 = Fiddle::TYPE_INT32_T
    U32 = -Fiddle::TYPE_INT32_T
    SIZE = Fiddle::TYPE_SIZE_T
    PTR = Fiddle::TYPE_VOIDP
    VOID = Fiddle::TYPE_VOID
    SIZE_BYTES = Fiddle::SIZEOF_SIZE_T
    SIZE_PACK = { 4 => "L", 8 => "Q" }.fetch(SIZE_BYTES)

    # name => [argument types, return type]
    SIGNATURES = {
      fastslhdsa_abi_version: [[], I32],
      fastslhdsa_check_abi: [[I32], I32],
      fastslhdsa_version: [[], PTR],
      fastslhdsa_status_string: [[I32], PTR],
      fastslhdsa_cpu_variant: [[], PTR],
      fastslhdsa_signer_size: [[I32, I32], SIZE],
      fastslhdsa_zeroize: [[PTR, SIZE], VOID],
      fastslhdsa_keygen: [[I32, PTR, SIZE, PTR, SIZE], I32],
      fastslhdsa_keygen_from_seed: [[I32, PTR, SIZE, PTR, SIZE, PTR, SIZE], I32],
      fastslhdsa_public_key_from_secret_key: [[I32, PTR, SIZE, PTR, SIZE], I32],
      fastslhdsa_sign: [[I32, PTR, SIZE, PTR, SIZE, PTR, SIZE, PTR, SIZE, PTR], I32],
      fastslhdsa_sign_deterministic: [[I32, PTR, SIZE, PTR, SIZE, PTR, SIZE, PTR, SIZE, PTR], I32],
      fastslhdsa_sign_prehash: [[I32, I32, PTR, SIZE, PTR, SIZE, PTR, SIZE, PTR, SIZE, PTR], I32],
      fastslhdsa_sign_prehash_deterministic: [[I32, I32, PTR, SIZE, PTR, SIZE, PTR, SIZE, PTR, SIZE, PTR], I32],
      fastslhdsa_verify: [[I32, PTR, SIZE, PTR, SIZE, PTR, SIZE, PTR, SIZE], I32],
      fastslhdsa_verify_prehash: [[I32, I32, PTR, SIZE, PTR, SIZE, PTR, SIZE, PTR, SIZE], I32],
      fastslhdsa_signer_init: [[PTR, SIZE, I32, PTR, SIZE, U32, I32], I32],
      fastslhdsa_signer_sign: [[PTR, PTR, SIZE, PTR, SIZE, PTR, SIZE, PTR], I32],
      fastslhdsa_signer_sign_deterministic: [[PTR, PTR, SIZE, PTR, SIZE, PTR, SIZE, PTR], I32],
      fastslhdsa_signer_sign_prehash: [[PTR, I32, PTR, SIZE, PTR, SIZE, PTR, SIZE, PTR], I32],
      fastslhdsa_signer_sign_prehash_deterministic: [[PTR, I32, PTR, SIZE, PTR, SIZE, PTR, SIZE, PTR], I32],
      fastslhdsa_signer_public_key: [[PTR, PTR, SIZE], I32],
      fastslhdsa_signer_destroy: [[PTR], I32]
    }.freeze

    def self.open_library(path)
      Fiddle.dlopen(path)
    rescue Fiddle::DLError => e
      raise LibraryError, "cannot load the fastslhdsa native library #{path}: #{e.message}"
    end

    def self.bind(handle)
      SIGNATURES.to_h do |name, (arguments, result)|
        address = begin
          handle[name.to_s]
        rescue Fiddle::DLError
          raise LibraryError, "the fastslhdsa native library lacks #{name}; it is not ABI #{ABI_VERSION}"
        end
        [name, Fiddle::Function.new(address, arguments, result, name: name.to_s)]
      end.freeze
    end

    LIBRARY_PATH = Platform.library_path
    FUNCTIONS = bind(open_library(LIBRARY_PATH))
    private_constant :FUNCTIONS, :SIGNATURES

    def self.call(name, *arguments) = FUNCTIONS.fetch(name).call(*arguments)

    def self.status_string(status) = call(:fastslhdsa_status_string, status).to_s

    # Raises the typed error of a non-OK status.
    def self.check!(status)
      return if status == OK

      klass = ERRORS.fetch(status, InvalidArgumentError)
      raise klass.new("#{status_string(status)} (status #{status})", status: status)
    end

    def self.check_abi!
      status = call(:fastslhdsa_check_abi, ABI_VERSION)
      return if status == OK

      raise AbiMismatchError.new(
        "the fastslhdsa native library at #{LIBRARY_PATH} has ABI version #{call(:fastslhdsa_abi_version)}, " \
        "this gem needs #{ABI_VERSION}; reinstall the gem so the bundled library matches",
        status: status
      )
    end
    check_abi!

    def self.zeroize(pointer, length) = call(:fastslhdsa_zeroize, pointer, length)

    # Native memory released by the GC if not freed explicitly.
    def self.scratch(length) = Fiddle::Pointer.malloc([length, 1].max, Fiddle::RUBY_FREE)

    # Yields a native copy of a byte String and its length (NULL for "").
    def self.with_bytes(bytes)
      length = bytes.bytesize
      return yield(Fiddle::NULL, 0) if length.zero?

      pointer = scratch(length)
      pointer[0, length] = bytes
      begin
        yield pointer, length
      ensure
        pointer.call_free
      end
    end

    # Calls a signing function with a fresh signature buffer; returns the
    # signature as a binary String. The block calls the function with
    # (signature pointer, capacity, length pointer) appended.
    def self.with_signature_output(capacity)
      signature = scratch(capacity)
      length = scratch(SIZE_BYTES)
      begin
        check!(yield(signature, capacity, length))
        produced = length[0, SIZE_BYTES].unpack1(SIZE_PACK)
        raise InvalidArgumentError, "library wrote #{produced} signature bytes, expected #{capacity}" if produced != capacity

        signature[0, produced].force_encoding(Encoding::BINARY)
      ensure
        signature.call_free
        length.call_free
      end
    end
  end
  private_constant :Native
end
