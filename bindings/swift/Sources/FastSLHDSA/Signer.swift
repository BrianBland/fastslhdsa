import CFastSLHDSA
import Foundation

/// The fastest way to sign many messages with one key: holds the validated
/// key, a verified cache of the top hypertree layers and worker threads.
///
/// Thread safety: a `Signer` is `Sendable`. Calls on one signer are
/// serialised by a lock (one signature at a time, each using all of the
/// signer's threads); use one signer per task for parallel signing.
///
/// Lifetime: `close()` (idempotent) stops the threads and zeroizes the
/// signer's memory, including its copy of the secret key; `deinit` does the
/// same. Every call after `close()` throws `.signerClosed`.
public final class Signer: @unchecked Sendable {
    /// The parameter set of the key.
    public let parameterSet: ParameterSet
    /// The public key of the signer's secret key.
    public let publicKey: PublicKey

    private let lock = NSLock()
    /// Signer memory owned by this object; nil once closed. Guarded by lock.
    private var memory: UnsafeMutableRawPointer?
    private let memoryBytes: Int

    /// Most threads a signer may run, the calling thread included.
    public static let threadsMax = 16
    /// Most hypertree layers a signer may cache.
    public static let cacheLayersMax = 2

    /// A signer of secretKey. `threads` 0 runs min(logical CPUs, 8) threads,
    /// 1 runs none besides the caller, at most `threadsMax`. `cacheLayers`
    /// 0, 1 or 2 (2 is fastest; building it takes longer than one signature).
    public init(_ secretKey: borrowing SecretKey, threads: Int = 0, cacheLayers: Int = 2) throws(FastSLHDSAError) {
        try NativeLibrary.ensureCompatible()
        guard (0...Signer.threadsMax).contains(threads) else {
            throw FastSLHDSAError(status: Status.badThreadCount, detail: "threads must be 0...\(Signer.threadsMax), not \(threads)")
        }
        guard (0...Signer.cacheLayersMax).contains(cacheLayers) else {
            throw FastSLHDSAError(status: Status.badParameter, detail: "cacheLayers must be 0...\(Signer.cacheLayersMax), not \(cacheLayers)")
        }
        let set = secretKey.parameterSet
        let size = fastslhdsa_signer_size(set.cValue, Int32(cacheLayers))
        precondition(size > 0, "every parameter set and cache layer count has a signer size")
        let memory = UnsafeMutableRawPointer.allocate(byteCount: size, alignment: Int(fastslhdsa_signer_align()))
        let status = fastslhdsa_signer_init(
            memory, size, set.cValue, secretKey.pointer, secretKey.count, UInt32(threads), Int32(cacheLayers)
        )
        guard status == Status.ok else {
            // On error the library zeroed the memory and left no thread running.
            memory.deallocate()
            throw FastSLHDSAError(status: status)
        }
        self.parameterSet = set
        self.publicKey = secretKey.publicKey
        self.memory = memory
        self.memoryBytes = size
        assert(Signer.signerPublicKey(memory, set) == secretKey.publicKey.rawRepresentation, "signer public key")
    }

    deinit {
        close()
    }

    /// Stops the worker threads and zeroizes the signer's memory. Idempotent.
    /// Waits for a call running on another thread to finish first.
    public func close() {
        lock.lock()
        defer { lock.unlock() }
        guard let memory else { return }
        let status = fastslhdsa_signer_destroy(memory)
        self.memory = nil
        // The lock rules out BUSY. Should destroy ever fail the memory is leaked,
        // never freed under a running thread.
        if status == Status.ok {
            memory.deallocate()
        } else {
            assertionFailure("fastslhdsa_signer_destroy: \(FastSLHDSAError(status: status))")
        }
    }

    /// Whether `close()` ran.
    public var isClosed: Bool {
        lock.lock()
        defer { lock.unlock() }
        return memory == nil
    }

    /// Hedged signature of message (the FIPS 205 default).
    public func sign(_ message: some ContiguousBytes, context: some ContiguousBytes = [UInt8]()) throws(FastSLHDSAError) -> Signature {
        try signImpl(message, context, prehash: nil, deterministic: false)
    }

    /// Deterministic signature: the same message and context always give the same bytes.
    public func signDeterministic(_ message: some ContiguousBytes, context: some ContiguousBytes = [UInt8]()) throws(FastSLHDSAError) -> Signature {
        try signImpl(message, context, prehash: nil, deterministic: true)
    }

    /// Hedged HashSLH-DSA signature; `message` is the message itself.
    public func signPreHashed(_ message: some ContiguousBytes, hash: PreHash, context: some ContiguousBytes = [UInt8]()) throws(FastSLHDSAError) -> Signature {
        try signImpl(message, context, prehash: hash, deterministic: false)
    }

    /// Deterministic HashSLH-DSA signature.
    public func signPreHashedDeterministic(_ message: some ContiguousBytes, hash: PreHash, context: some ContiguousBytes = [UInt8]()) throws(FastSLHDSAError) -> Signature {
        try signImpl(message, context, prehash: hash, deterministic: true)
    }

    /// `sign` off the caller's actor.
    public func sign(_ message: some ContiguousBytes & Sendable, context: some ContiguousBytes & Sendable = [UInt8]()) async throws(FastSLHDSAError) -> Signature {
        try signImpl(message, context, prehash: nil, deterministic: false)
    }

    /// `signDeterministic` off the caller's actor.
    public func signDeterministic(_ message: some ContiguousBytes & Sendable, context: some ContiguousBytes & Sendable = [UInt8]()) async throws(FastSLHDSAError) -> Signature {
        try signImpl(message, context, prehash: nil, deterministic: true)
    }

    /// `signPreHashed` off the caller's actor.
    public func signPreHashed(_ message: some ContiguousBytes & Sendable, hash: PreHash, context: some ContiguousBytes & Sendable = [UInt8]()) async throws(FastSLHDSAError) -> Signature {
        try signImpl(message, context, prehash: hash, deterministic: false)
    }

    /// `signPreHashedDeterministic` off the caller's actor.
    public func signPreHashedDeterministic(_ message: some ContiguousBytes & Sendable, hash: PreHash, context: some ContiguousBytes & Sendable = [UInt8]()) async throws(FastSLHDSAError) -> Signature {
        try signImpl(message, context, prehash: hash, deterministic: true)
    }

    private func signImpl(
        _ message: some ContiguousBytes,
        _ context: some ContiguousBytes,
        prehash: PreHash?,
        deterministic: Bool
    ) throws(FastSLHDSAError) -> Signature {
        lock.lock()
        defer { lock.unlock() }
        guard let signer = memory else {
            throw FastSLHDSAError(status: Status.badHandle, detail: "the signer was closed")
        }
        let set = parameterSet
        return try withBytes(message) { (messagePointer, messageLength) throws(FastSLHDSAError) in
            try withBytes(context) { (contextPointer, contextLength) throws(FastSLHDSAError) in
                try makeSignature(set) { output, capacity, length in
                    switch (prehash, deterministic) {
                    case (nil, false):
                        return fastslhdsa_signer_sign(
                            signer, messagePointer, messageLength, contextPointer, contextLength, output, capacity, length
                        )
                    case (nil, true):
                        return fastslhdsa_signer_sign_deterministic(
                            signer, messagePointer, messageLength, contextPointer, contextLength, output, capacity, length
                        )
                    case (let hash?, false):
                        return fastslhdsa_signer_sign_prehash(
                            signer, hash.cValue, messagePointer, messageLength, contextPointer, contextLength,
                            output, capacity, length
                        )
                    case (let hash?, true):
                        return fastslhdsa_signer_sign_prehash_deterministic(
                            signer, hash.cValue, messagePointer, messageLength, contextPointer, contextLength,
                            output, capacity, length
                        )
                    }
                }
            }
        }
    }

    private static func signerPublicKey(_ signer: UnsafeMutableRawPointer, _ set: ParameterSet) -> [UInt8] {
        let length = set.publicKeyBytes
        return [UInt8](unsafeUninitializedCapacity: length) { buffer, count in
            let status = fastslhdsa_signer_public_key(signer, buffer.baseAddress!, length)
            precondition(status == Status.ok, "a live signer reports its public key")
            count = length
        }
    }
}
