# frozen_string_literal: true

module FastSLHDSA
  # Base class of every error this gem raises. #status is the library's
  # status code (a negative Integer) or nil for errors detected in Ruby.
  class Error < StandardError
    attr_reader :status

    def initialize(message = nil, status: nil)
      @status = status
      super(message)
    end
  end

  # A programmer error: a bad argument (wrong length, unknown parameter set,
  # over-long context, mismatched parameter sets, bad thread count).
  class InvalidArgumentError < Error; end
  # A key, seed or signature length differs from the parameter set's.
  class LengthError < InvalidArgumentError; end
  # The context is longer than CONTEXT_BYTES_MAX (255) bytes.
  class ContextTooLongError < InvalidArgumentError; end
  # A signer was asked for more threads than the library allows.
  class ThreadCountError < InvalidArgumentError; end
  # Two objects of different parameter sets were combined.
  class ParameterSetMismatchError < InvalidArgumentError; end
  # The secret key's PK.root does not match SK.seed and PK.seed.
  class InvalidKeyError < Error; end
  # Only raised if the library reports an invalid signature from a call that
  # is not a verification; #verify returns false instead.
  class InvalidSignatureError < Error; end
  # A signing self-check failed and no signature was released. Retrying is
  # allowed; repeated failures mean broken hardware or memory corruption.
  class FaultDetectedError < Error; end
  # The signer's cache failed its check against PK.root.
  class CacheMismatchError < FaultDetectedError; end
  # The operating system's random source failed. There is no fallback.
  class RandomUnavailableError < Error; end
  # Another call is using this signer right now.
  class BusyError < Error; end
  # The signer was closed, or the secret key was zeroized.
  class ClosedError < Error; end
  # The operating system refused to start the signer's worker threads.
  class ThreadStartError < Error; end
  # The native library could not be loaded, or its ABI version differs.
  class LibraryError < Error; end
  # No bundled native library exists for this platform.
  class UnsupportedPlatformError < LibraryError; end
  # The loaded native library has a different ABI version.
  class AbiMismatchError < LibraryError; end
end
