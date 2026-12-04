//! Typed errors for every non-OK status of the C ABI.

use core::fmt;

use crate::ffi;

/// What went wrong, one variant per status of the C ABI.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum ErrorKind {
    /// Unknown parameter set, pre-hash function or cache layer count.
    BadParameter,
    /// A key, seed or signature length differs from the parameter set's.
    BadLength,
    /// A required pointer was NULL (cannot happen through this crate).
    NullPointer,
    /// The context is longer than 255 bytes.
    ContextTooLong,
    /// The secret key's PK.root does not match SK.seed and PK.seed.
    KeyInconsistent,
    /// A signing self-check failed (hardware fault or memory corruption);
    /// no signature was released. Retrying is allowed; repeated failures
    /// mean broken hardware.
    FaultDetected,
    /// The signer's cache failed its check against PK.root.
    CacheMismatch,
    /// The operating system's random source failed or is missing.
    RandomUnavailable,
    /// An output buffer was too small (cannot happen through this crate).
    BufferTooSmall,
    /// Another call was using the signer.
    Busy,
    /// The linked library's ABI version differs from this crate's.
    AbiMismatch,
    /// The signer was closed or never initialized.
    BadHandle,
    /// An output buffer overlapped an input (cannot happen through this crate).
    Overlap,
    /// The thread count is above the library's limit.
    BadThreadCount,
    /// The operating system refused to start the signer's threads.
    ThreadStartFailed,
    /// The signature does not verify. `verify` returns `false` instead; only
    /// the RustCrypto `signature::Verifier` adapter reports it as an error.
    InvalidSignature,
    /// A status this crate does not know.
    Unknown,
}

/// An error of the native library: its status code and its message.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct Error {
    status: i32,
}

impl Error {
    pub(crate) fn from_status(status: i32) -> Error {
        assert!(status != fastslhdsa_sys::FASTSLHDSA_OK, "an OK status is not an error");
        Error { status }
    }

    /// The C ABI status code (a negative `FASTSLHDSA_ERR_*` value).
    pub fn status(&self) -> i32 {
        self.status
    }

    /// The library's English message for the status.
    pub fn message(&self) -> &'static str {
        ffi::status_string(self.status)
    }

    /// The kind of error.
    pub fn kind(&self) -> ErrorKind {
        use fastslhdsa_sys as sys;
        match self.status {
            sys::FASTSLHDSA_ERR_INVALID_SIGNATURE => ErrorKind::InvalidSignature,
            sys::FASTSLHDSA_ERR_BAD_PARAM => ErrorKind::BadParameter,
            sys::FASTSLHDSA_ERR_BAD_LENGTH => ErrorKind::BadLength,
            sys::FASTSLHDSA_ERR_NULL_POINTER => ErrorKind::NullPointer,
            sys::FASTSLHDSA_ERR_CONTEXT_TOO_LONG => ErrorKind::ContextTooLong,
            sys::FASTSLHDSA_ERR_KEY_INCONSISTENT => ErrorKind::KeyInconsistent,
            sys::FASTSLHDSA_ERR_FAULT_DETECTED => ErrorKind::FaultDetected,
            sys::FASTSLHDSA_ERR_CACHE_MISMATCH => ErrorKind::CacheMismatch,
            sys::FASTSLHDSA_ERR_RANDOM_UNAVAILABLE => ErrorKind::RandomUnavailable,
            sys::FASTSLHDSA_ERR_BUFFER_TOO_SMALL => ErrorKind::BufferTooSmall,
            sys::FASTSLHDSA_ERR_BUSY => ErrorKind::Busy,
            sys::FASTSLHDSA_ERR_ABI_MISMATCH => ErrorKind::AbiMismatch,
            sys::FASTSLHDSA_ERR_BAD_HANDLE => ErrorKind::BadHandle,
            sys::FASTSLHDSA_ERR_OVERLAP => ErrorKind::Overlap,
            sys::FASTSLHDSA_ERR_BAD_THREAD_COUNT => ErrorKind::BadThreadCount,
            sys::FASTSLHDSA_ERR_THREAD_START_FAILED => ErrorKind::ThreadStartFailed,
            _ => ErrorKind::Unknown,
        }
    }
}

impl fmt::Debug for Error {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Error")
            .field("kind", &self.kind())
            .field("status", &self.status)
            .field("message", &self.message())
            .finish()
    }
}

impl fmt::Display for Error {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "fastslhdsa: {} (status {})", self.message(), self.status)
    }
}

impl core::error::Error for Error {}

/// Status of a call to the C ABI as a `Result`.
pub(crate) fn check(status: i32) -> Result<(), Error> {
    if status == fastslhdsa_sys::FASTSLHDSA_OK {
        Ok(())
    } else {
        Err(Error::from_status(status))
    }
}
