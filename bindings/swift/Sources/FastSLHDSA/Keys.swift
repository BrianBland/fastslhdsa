import CFastSLHDSA
import Foundation

/// An SLH-DSA public key of one parameter set. Its length is checked at construction.
public struct PublicKey: Sendable, Hashable, CustomStringConvertible {
    /// The parameter set this key belongs to.
    public let parameterSet: ParameterSet
    /// The encoded key PK.seed || PK.root.
    public let rawRepresentation: [UInt8]

    /// A public key from its encoding; throws `.badLength` for a wrong length.
    public init(parameterSet: ParameterSet, rawRepresentation bytes: some ContiguousBytes) throws(FastSLHDSAError) {
        try NativeLibrary.ensureCompatible()
        let copy = bytes.withUnsafeBytes { [UInt8]($0) }
        guard copy.count == parameterSet.publicKeyBytes else {
            throw FastSLHDSAError(
                status: Status.badLength,
                detail: "a \(parameterSet.name) public key has \(parameterSet.publicKeyBytes) bytes, not \(copy.count)"
            )
        }
        self.init(validated: parameterSet, bytes: copy)
    }

    init(validated parameterSet: ParameterSet, bytes: [UInt8]) {
        precondition(bytes.count == parameterSet.publicKeyBytes, "public key length")
        self.parameterSet = parameterSet
        self.rawRepresentation = bytes
    }

    /// The encoding as Data.
    public var dataRepresentation: Data { Data(rawRepresentation) }

    public var description: String {
        let prefix = rawRepresentation.prefix(8).map { String(format: "%02x", $0) }.joined()
        return "PublicKey(\(parameterSet.name), \(prefix)...)"
    }

    /// Whether signature is a valid signature of message under this key; see
    /// `FastSLHDSA.isValidSignature(_:for:publicKey:context:)`.
    public func isValidSignature(
        _ signature: Signature,
        for message: some ContiguousBytes,
        context: some ContiguousBytes = [UInt8]()
    ) throws(FastSLHDSAError) -> Bool {
        try FastSLHDSA.isValidSignature(signature, for: message, publicKey: self, context: context)
    }
}

/// An SLH-DSA signature of one parameter set. Its length is checked at construction.
public struct Signature: Sendable, Hashable, CustomStringConvertible {
    /// The parameter set this signature belongs to.
    public let parameterSet: ParameterSet
    /// The encoded signature.
    public let rawRepresentation: [UInt8]

    /// A signature from its encoding; throws `.badLength` for a wrong length.
    /// To verify bytes of unknown length, pass them to `isValidSignature` directly,
    /// which returns `false` for a wrong length.
    public init(parameterSet: ParameterSet, rawRepresentation bytes: some ContiguousBytes) throws(FastSLHDSAError) {
        try NativeLibrary.ensureCompatible()
        let copy = bytes.withUnsafeBytes { [UInt8]($0) }
        guard copy.count == parameterSet.signatureBytes else {
            throw FastSLHDSAError(
                status: Status.badLength,
                detail: "a \(parameterSet.name) signature has \(parameterSet.signatureBytes) bytes, not \(copy.count)"
            )
        }
        self.init(validated: parameterSet, bytes: copy)
    }

    init(validated parameterSet: ParameterSet, bytes: [UInt8]) {
        precondition(bytes.count == parameterSet.signatureBytes, "signature length")
        self.parameterSet = parameterSet
        self.rawRepresentation = bytes
    }

    /// The encoding as Data.
    public var dataRepresentation: Data { Data(rawRepresentation) }

    public var description: String {
        "Signature(\(parameterSet.name), \(rawRepresentation.count) bytes)"
    }
}

/// An SLH-DSA secret key SK.seed || SK.prf || PK.seed || PK.root.
///
/// Non-copyable: exactly one owner holds the key bytes, which live in their own
/// allocation and are zeroized when the key is dropped (`deinit`) or explicitly
/// with `zeroize()`. It cannot be printed, logged, encoded or passed where a
/// `PublicKey` is expected; `exportedBytes()` is the one way to get the bytes out.
public struct SecretKey: ~Copyable {
    /// The parameter set this key belongs to.
    public let parameterSet: ParameterSet
    /// The public key of this secret key, recomputed by the library.
    public let publicKey: PublicKey
    private let storage: UnsafeMutableRawBufferPointer

    /// A secret key from its encoding. The library validates the length and
    /// recomputes PK.root (`.badLength`, `.keyInconsistent`). The bytes are
    /// copied; wipe your own copy afterwards.
    public init(parameterSet: ParameterSet, rawRepresentation bytes: some ContiguousBytes) throws(FastSLHDSAError) {
        try NativeLibrary.ensureCompatible()
        let length = bytes.withUnsafeBytes { $0.count }
        guard length == parameterSet.secretKeyBytes else {
            throw FastSLHDSAError(
                status: Status.badLength,
                detail: "a \(parameterSet.name) secret key has \(parameterSet.secretKeyBytes) bytes, not \(length)"
            )
        }
        let storage = SecretKey.allocate(parameterSet)
        bytes.withUnsafeBytes { source in storage.copyMemory(from: source) }
        let publicKey: PublicKey
        do {
            publicKey = try SecretKey.derivePublicKey(parameterSet, storage)
        } catch {
            SecretKey.release(storage)
            throw error
        }
        self.parameterSet = parameterSet
        self.publicKey = publicKey
        self.storage = storage
    }

    /// Takes ownership of storage, which holds a key the library wrote.
    init(owning storage: UnsafeMutableRawBufferPointer, parameterSet: ParameterSet, publicKey: PublicKey) {
        precondition(storage.count == parameterSet.secretKeyBytes, "secret key length")
        precondition(publicKey.parameterSet == parameterSet, "key pair parameter sets")
        self.parameterSet = parameterSet
        self.publicKey = publicKey
        self.storage = storage
    }

    deinit {
        SecretKey.release(storage)
    }

    /// A copy of the encoded secret key. The caller owns it and must wipe it.
    public func exportedBytes() -> [UInt8] {
        [UInt8](UnsafeRawBufferPointer(storage))
    }

    /// Calls body with the encoded secret key, valid only inside body.
    public func withUnsafeBytes<R, E: Error>(_ body: (UnsafeRawBufferPointer) throws(E) -> R) throws(E) -> R {
        try body(UnsafeRawBufferPointer(storage))
    }

    /// Zeroizes and releases the key now instead of at the end of its scope.
    public consuming func zeroize() {}

    /// The key bytes as the C ABI takes them.
    var pointer: UnsafePointer<UInt8> {
        UnsafePointer(storage.baseAddress!.assumingMemoryBound(to: UInt8.self))
    }

    var count: Int { storage.count }

    static func allocate(_ parameterSet: ParameterSet) -> UnsafeMutableRawBufferPointer {
        let length = parameterSet.secretKeyBytes
        precondition(length > 0, "every parameter set has a secret key length")
        let storage = UnsafeMutableRawBufferPointer.allocate(byteCount: length, alignment: MemoryLayout<UInt64>.alignment)
        storage.initializeMemory(as: UInt8.self, repeating: 0)
        return storage
    }

    static func release(_ storage: UnsafeMutableRawBufferPointer) {
        fastslhdsa_zeroize(storage.baseAddress, storage.count)
        storage.deallocate()
    }

    private static func derivePublicKey(
        _ parameterSet: ParameterSet,
        _ storage: UnsafeMutableRawBufferPointer
    ) throws(FastSLHDSAError) -> PublicKey {
        let length = parameterSet.publicKeyBytes
        var status = Status.ok
        let bytes = [UInt8](unsafeUninitializedCapacity: length) { buffer, count in
            status = fastslhdsa_public_key_from_secret_key(
                parameterSet.cValue,
                storage.baseAddress!.assumingMemoryBound(to: UInt8.self), storage.count,
                buffer.baseAddress!, length
            )
            count = length
        }
        try Status.check(status)
        return PublicKey(validated: parameterSet, bytes: bytes)
    }
}

// The key bytes have exactly one owner and are only read after construction.
extension SecretKey: @unchecked Sendable {}

/// A public key and its secret key. Take the parts apart with
/// `let publicKey = pair.publicKey` and `let secretKey = pair.secretKey`.
@frozen
public struct KeyPair: ~Copyable, Sendable {
    public let publicKey: PublicKey
    public let secretKey: SecretKey
}
