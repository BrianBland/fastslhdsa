import CFastSLHDSA
import Foundation

/// SLH-DSA (FIPS 205) key generation, signing and verification.
///
/// Every function is thread-safe. Signing is hedged (fresh randomness per
/// signature) unless the function says `Deterministic`, and every signature is
/// self-checked by the library before it is returned. Byte inputs are anything
/// `ContiguousBytes`: `[UInt8]`, `Data`, `UnsafeRawBufferPointer`, ...
/// A context is 0 to 255 bytes.
///
/// The `async` overloads run the same work off the caller's actor.
public enum FastSLHDSA {
    // MARK: Keys

    /// A fresh key pair from operating system randomness.
    public static func generateKey(_ parameterSet: ParameterSet = .default) throws(FastSLHDSAError) -> KeyPair {
        try generate(parameterSet, seed: nil)
    }

    /// The key pair of seed = SK.seed || SK.prf || PK.seed (3n bytes):
    /// deterministic, for derivation from a master secret and test vectors.
    public static func generateKey(
        _ parameterSet: ParameterSet = .default,
        fromSeed seed: some ContiguousBytes
    ) throws(FastSLHDSAError) -> KeyPair {
        var pair: KeyPair?
        try withBytes(seed) { (pointer, length) throws(FastSLHDSAError) in
            pair = try generate(parameterSet, seed: UnsafeBufferPointer(start: pointer, count: length))
        }
        guard let pair = pair.take() else { preconditionFailure("generate returns a key pair or throws") }
        return pair
    }

    // MARK: Signing

    /// slh_sign, hedged: a fresh random value per signature (the FIPS 205 default).
    public static func sign(
        _ message: some ContiguousBytes,
        using secretKey: borrowing SecretKey,
        context: some ContiguousBytes = [UInt8]()
    ) throws(FastSLHDSAError) -> Signature {
        try signImpl(message, secretKey, context, prehash: nil, deterministic: false)
    }

    /// slh_sign, deterministic: the same key, message and context always give
    /// the same signature. Prefer `sign` unless you need reproducible output.
    public static func signDeterministic(
        _ message: some ContiguousBytes,
        using secretKey: borrowing SecretKey,
        context: some ContiguousBytes = [UInt8]()
    ) throws(FastSLHDSAError) -> Signature {
        try signImpl(message, secretKey, context, prehash: nil, deterministic: true)
    }

    /// hash_slh_sign (HashSLH-DSA), hedged. `message` is the message itself:
    /// the library computes its digest with `hash`.
    public static func signPreHashed(
        _ message: some ContiguousBytes,
        hash: PreHash,
        using secretKey: borrowing SecretKey,
        context: some ContiguousBytes = [UInt8]()
    ) throws(FastSLHDSAError) -> Signature {
        try signImpl(message, secretKey, context, prehash: hash, deterministic: false)
    }

    /// hash_slh_sign (HashSLH-DSA), deterministic.
    public static func signPreHashedDeterministic(
        _ message: some ContiguousBytes,
        hash: PreHash,
        using secretKey: borrowing SecretKey,
        context: some ContiguousBytes = [UInt8]()
    ) throws(FastSLHDSAError) -> Signature {
        try signImpl(message, secretKey, context, prehash: hash, deterministic: true)
    }

    // MARK: Verification

    /// slh_verify: `true` only for a valid signature, `false` for an invalid one
    /// (including one of another parameter set). Throws only for programmer
    /// errors, such as a context longer than 255 bytes.
    public static func isValidSignature(
        _ signature: Signature,
        for message: some ContiguousBytes,
        publicKey: PublicKey,
        context: some ContiguousBytes = [UInt8]()
    ) throws(FastSLHDSAError) -> Bool {
        try verifyImpl(signature.rawRepresentation, message, publicKey, context, prehash: nil)
    }

    /// slh_verify of signature bytes of any length: `false` for a wrong length.
    public static func isValidSignature(
        bytes signature: some ContiguousBytes,
        for message: some ContiguousBytes,
        publicKey: PublicKey,
        context: some ContiguousBytes = [UInt8]()
    ) throws(FastSLHDSAError) -> Bool {
        try verifyImpl(signature, message, publicKey, context, prehash: nil)
    }

    /// hash_slh_verify (HashSLH-DSA); `message` is the message itself.
    public static func isValidPreHashedSignature(
        _ signature: Signature,
        for message: some ContiguousBytes,
        hash: PreHash,
        publicKey: PublicKey,
        context: some ContiguousBytes = [UInt8]()
    ) throws(FastSLHDSAError) -> Bool {
        try verifyImpl(signature.rawRepresentation, message, publicKey, context, prehash: hash)
    }

    /// hash_slh_verify of signature bytes of any length: `false` for a wrong length.
    public static func isValidPreHashedSignature(
        bytes signature: some ContiguousBytes,
        for message: some ContiguousBytes,
        hash: PreHash,
        publicKey: PublicKey,
        context: some ContiguousBytes = [UInt8]()
    ) throws(FastSLHDSAError) -> Bool {
        try verifyImpl(signature, message, publicKey, context, prehash: hash)
    }

    // MARK: Async

    /// `sign` off the caller's actor.
    public static func sign(
        _ message: some ContiguousBytes & Sendable,
        using secretKey: borrowing SecretKey,
        context: some ContiguousBytes & Sendable = [UInt8]()
    ) async throws(FastSLHDSAError) -> Signature {
        try signImpl(message, secretKey, context, prehash: nil, deterministic: false)
    }

    /// `signDeterministic` off the caller's actor.
    public static func signDeterministic(
        _ message: some ContiguousBytes & Sendable,
        using secretKey: borrowing SecretKey,
        context: some ContiguousBytes & Sendable = [UInt8]()
    ) async throws(FastSLHDSAError) -> Signature {
        try signImpl(message, secretKey, context, prehash: nil, deterministic: true)
    }

    /// `signPreHashed` off the caller's actor.
    public static func signPreHashed(
        _ message: some ContiguousBytes & Sendable,
        hash: PreHash,
        using secretKey: borrowing SecretKey,
        context: some ContiguousBytes & Sendable = [UInt8]()
    ) async throws(FastSLHDSAError) -> Signature {
        try signImpl(message, secretKey, context, prehash: hash, deterministic: false)
    }

    /// `signPreHashedDeterministic` off the caller's actor.
    public static func signPreHashedDeterministic(
        _ message: some ContiguousBytes & Sendable,
        hash: PreHash,
        using secretKey: borrowing SecretKey,
        context: some ContiguousBytes & Sendable = [UInt8]()
    ) async throws(FastSLHDSAError) -> Signature {
        try signImpl(message, secretKey, context, prehash: hash, deterministic: true)
    }

    /// `isValidSignature` off the caller's actor.
    public static func isValidSignature(
        _ signature: Signature,
        for message: some ContiguousBytes & Sendable,
        publicKey: PublicKey,
        context: some ContiguousBytes & Sendable = [UInt8]()
    ) async throws(FastSLHDSAError) -> Bool {
        try verifyImpl(signature.rawRepresentation, message, publicKey, context, prehash: nil)
    }

    /// `isValidPreHashedSignature` off the caller's actor.
    public static func isValidPreHashedSignature(
        _ signature: Signature,
        for message: some ContiguousBytes & Sendable,
        hash: PreHash,
        publicKey: PublicKey,
        context: some ContiguousBytes & Sendable = [UInt8]()
    ) async throws(FastSLHDSAError) -> Bool {
        try verifyImpl(signature.rawRepresentation, message, publicKey, context, prehash: hash)
    }

    // MARK: Implementation

    private static func generate(
        _ parameterSet: ParameterSet,
        seed: UnsafeBufferPointer<UInt8>?
    ) throws(FastSLHDSAError) -> KeyPair {
        try NativeLibrary.ensureCompatible()
        let storage = SecretKey.allocate(parameterSet)
        let secretKey = storage.baseAddress!.assumingMemoryBound(to: UInt8.self)
        let publicKeyLength = parameterSet.publicKeyBytes
        var status = Status.ok
        let publicKey = [UInt8](unsafeUninitializedCapacity: publicKeyLength) { buffer, count in
            if let seed {
                status = fastslhdsa_keygen_from_seed(
                    parameterSet.cValue, seed.baseAddress, seed.count,
                    buffer.baseAddress!, publicKeyLength, secretKey, storage.count
                )
            } else {
                status = fastslhdsa_keygen(parameterSet.cValue, buffer.baseAddress!, publicKeyLength, secretKey, storage.count)
            }
            count = publicKeyLength
        }
        guard status == Status.ok else {
            SecretKey.release(storage)
            throw FastSLHDSAError(status: status)
        }
        let key = PublicKey(validated: parameterSet, bytes: publicKey)
        return KeyPair(publicKey: key, secretKey: SecretKey(owning: storage, parameterSet: parameterSet, publicKey: key))
    }

    private static func signImpl(
        _ message: some ContiguousBytes,
        _ secretKey: borrowing SecretKey,
        _ context: some ContiguousBytes,
        prehash: PreHash?,
        deterministic: Bool
    ) throws(FastSLHDSAError) -> Signature {
        try NativeLibrary.ensureCompatible()
        let set = secretKey.parameterSet
        let key = secretKey.pointer
        let keyLength = secretKey.count
        return try withBytes(message) { (messagePointer, messageLength) throws(FastSLHDSAError) in
            try withBytes(context) { (contextPointer, contextLength) throws(FastSLHDSAError) in
                try makeSignature(set) { output, capacity, length in
                    switch (prehash, deterministic) {
                    case (nil, false):
                        return fastslhdsa_sign(
                            set.cValue, key, keyLength, messagePointer, messageLength,
                            contextPointer, contextLength, output, capacity, length
                        )
                    case (nil, true):
                        return fastslhdsa_sign_deterministic(
                            set.cValue, key, keyLength, messagePointer, messageLength,
                            contextPointer, contextLength, output, capacity, length
                        )
                    case (let hash?, false):
                        return fastslhdsa_sign_prehash(
                            set.cValue, hash.cValue, key, keyLength, messagePointer, messageLength,
                            contextPointer, contextLength, output, capacity, length
                        )
                    case (let hash?, true):
                        return fastslhdsa_sign_prehash_deterministic(
                            set.cValue, hash.cValue, key, keyLength, messagePointer, messageLength,
                            contextPointer, contextLength, output, capacity, length
                        )
                    }
                }
            }
        }
    }

    private static func verifyImpl(
        _ signature: some ContiguousBytes,
        _ message: some ContiguousBytes,
        _ publicKey: PublicKey,
        _ context: some ContiguousBytes,
        prehash: PreHash?
    ) throws(FastSLHDSAError) -> Bool {
        try NativeLibrary.ensureCompatible()
        let set = publicKey.parameterSet
        let status: Int32 = publicKey.rawRepresentation.withUnsafeBufferPointer { key in
            withBytes(message) { messagePointer, messageLength in
                withBytes(context) { contextPointer, contextLength in
                    withBytes(signature) { signaturePointer, signatureLength in
                        if let prehash {
                            return fastslhdsa_verify_prehash(
                                set.cValue, prehash.cValue, key.baseAddress, key.count, messagePointer, messageLength,
                                contextPointer, contextLength, signaturePointer, signatureLength
                            )
                        }
                        return fastslhdsa_verify(
                            set.cValue, key.baseAddress, key.count, messagePointer, messageLength,
                            contextPointer, contextLength, signaturePointer, signatureLength
                        )
                    }
                }
            }
        }
        switch status {
        case Status.ok: return true
        case Status.invalidSignature: return false
        default: throw FastSLHDSAError(status: status)
        }
    }
}
