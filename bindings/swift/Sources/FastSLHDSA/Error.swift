import CFastSLHDSA

/// Every failure of the library, carrying its status code and the library's
/// English description of it.
///
/// Verification never throws for an invalid signature (it returns `false`);
/// it throws only for programmer errors such as a wrong-length public key or a
/// context longer than 255 bytes.
public struct FastSLHDSAError: Error, Sendable, Equatable, CustomStringConvertible {
    /// What went wrong, one case per library status.
    public enum Kind: Sendable, Equatable {
        /// The signature does not verify (only reported by APIs that cannot return `false`).
        case invalidSignature
        /// Unknown parameter set, pre-hash function or cache layer count.
        case badParameter
        /// A key, seed or signature length differs from the parameter set's.
        case badLength
        /// A required pointer was missing (never produced by this binding).
        case nullPointer
        /// The context is longer than 255 bytes.
        case contextTooLong
        /// The secret key's PK.root does not match SK.seed and PK.seed.
        case keyInconsistent
        /// A signing self-check failed; no signature was released. Retrying is
        /// allowed; repeated failures mean broken hardware or memory corruption.
        case faultDetected
        /// The signer's cache failed its check against PK.root; no signature was released.
        case cacheMismatch
        /// The operating system's random source failed or is missing.
        case randomUnavailable
        /// An output buffer was too small (never produced by this binding).
        case bufferTooSmall
        /// Another call is using the signer right now.
        case busy
        /// The loaded native library has a different ABI version than this package.
        case abiMismatch
        /// The signer was closed (use after close).
        case signerClosed
        /// An output overlapped an input (never produced by this binding).
        case overlap
        /// The thread count is above the library's limit.
        case badThreadCount
        /// The operating system refused to start the signer's worker threads.
        case threadStartFailed
        /// A status this version of the binding does not know.
        case unknown
    }

    /// The kind of failure.
    public let kind: Kind
    /// The library status code (a negative `FASTSLHDSA_ERR_*` value).
    public let status: Int32
    /// The library's description of the status, plus detail from the binding.
    public let message: String

    init(status: Int32, detail: String? = nil) {
        precondition(status != Status.ok, "an OK status is not an error")
        self.kind = Self.kind(of: status)
        self.status = status
        let text = String(cString: fastslhdsa_status_string(status))
        if let detail {
            self.message = "\(text): \(detail)"
        } else {
            self.message = text
        }
    }

    public var description: String {
        "FastSLHDSAError.\(kind) (status \(status)): \(message)"
    }

    static func kind(of status: Int32) -> Kind {
        switch status {
        case Status.invalidSignature: return .invalidSignature
        case Status.badParameter: return .badParameter
        case Status.badLength: return .badLength
        case Status.nullPointer: return .nullPointer
        case Status.contextTooLong: return .contextTooLong
        case Status.keyInconsistent: return .keyInconsistent
        case Status.faultDetected: return .faultDetected
        case Status.cacheMismatch: return .cacheMismatch
        case Status.randomUnavailable: return .randomUnavailable
        case Status.bufferTooSmall: return .bufferTooSmall
        case Status.busy: return .busy
        case Status.abiMismatch: return .abiMismatch
        case Status.badHandle: return .signerClosed
        case Status.overlap: return .overlap
        case Status.badThreadCount: return .badThreadCount
        case Status.threadStartFailed: return .threadStartFailed
        default: return .unknown
        }
    }
}

/// Library statuses (include/fastslhdsa.h).
enum Status {
    static let ok: Int32 = 0
    static let invalidSignature: Int32 = -1
    static let badParameter: Int32 = -2
    static let badLength: Int32 = -3
    static let nullPointer: Int32 = -4
    static let contextTooLong: Int32 = -5
    static let keyInconsistent: Int32 = -6
    static let faultDetected: Int32 = -7
    static let cacheMismatch: Int32 = -8
    static let randomUnavailable: Int32 = -9
    static let bufferTooSmall: Int32 = -10
    static let busy: Int32 = -11
    static let abiMismatch: Int32 = -12
    static let badHandle: Int32 = -13
    static let overlap: Int32 = -14
    static let badThreadCount: Int32 = -15
    static let threadStartFailed: Int32 = -16

    /// Throws the error of a non-OK status.
    @inline(__always)
    static func check(_ status: Int32) throws(FastSLHDSAError) {
        if status != ok {
            throw FastSLHDSAError(status: status)
        }
    }
}
