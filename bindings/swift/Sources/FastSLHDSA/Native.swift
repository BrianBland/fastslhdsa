import CFastSLHDSA
import Foundation

/// Facts about the native library this package links.
public enum NativeLibrary {
    /// The C ABI version this package was written for.
    public static let expectedABIVersion: Int32 = 1

    /// The ABI version of the linked library.
    public static var abiVersion: Int32 { fastslhdsa_abi_version() }

    /// "MAJOR.MINOR.PATCH" of the linked library.
    public static var version: String { String(cString: fastslhdsa_version()) }

    /// The SHA-256 code path the library picked for this CPU
    /// ("avx512_sha", "sha_ni", "sha2", "portable", ...).
    public static var cpuVariant: String { String(cString: fastslhdsa_cpu_variant()) }

    /// Checked once, on first use of any API of this package.
    private static let abiStatus: Int32 = fastslhdsa_check_abi(expectedABIVersion)

    /// Throws `.abiMismatch` when the linked library has another ABI version.
    static func ensureCompatible() throws(FastSLHDSAError) {
        if abiStatus != Status.ok {
            throw FastSLHDSAError(
                status: abiStatus,
                detail: "the linked fastslhdsa library has ABI version \(abiVersion) (\(version)) but this Swift package needs ABI version \(expectedABIVersion); rebuild the native library from the same checkout (bindings/swift/scripts/build-native)"
            )
        }
    }
}

/// Calls body with a byte pointer and length of bytes, valid only inside body.
@inline(__always)
func withBytes<R, E: Error>(
    _ bytes: some ContiguousBytes,
    _ body: (UnsafePointer<UInt8>?, Int) throws(E) -> R
) throws(E) -> R {
    // ContiguousBytes.withUnsafeBytes is rethrows, so the typed error travels in a Result.
    let result: Result<R, E> = bytes.withUnsafeBytes { raw in
        let pointer = raw.baseAddress?.assumingMemoryBound(to: UInt8.self)
        do throws(E) {
            return .success(try body(pointer, raw.count))
        } catch {
            return .failure(error)
        }
    }
    return try result.get()
}

/// A signature of set written by fill(signature, capacity, &length).
func makeSignature(
    _ set: ParameterSet,
    _ fill: (UnsafeMutablePointer<UInt8>, Int, UnsafeMutablePointer<Int>) -> Int32
) throws(FastSLHDSAError) -> Signature {
    let capacity = set.signatureBytes
    precondition(capacity > 0, "every parameter set has a signature length")
    var status = Status.ok
    let bytes = [UInt8](unsafeUninitializedCapacity: capacity) { buffer, count in
        var length = 0
        status = fill(buffer.baseAddress!, capacity, &length)
        count = status == Status.ok ? length : 0
        if status != Status.ok {
            // The library zeroed the buffer; mark it fully initialized and drop it.
            count = 0
        }
    }
    try Status.check(status)
    precondition(bytes.count == capacity, "the library writes exactly one signature")
    return Signature(validated: set, bytes: bytes)
}

/// A context as the C ABI takes it; lengths above 255 are rejected by the library.
typealias ContextBytes = ContiguousBytes
