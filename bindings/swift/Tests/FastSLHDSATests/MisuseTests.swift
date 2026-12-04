import FastSLHDSA
import Foundation
import XCTest

/// Every way a caller can hold the API wrong ends in a typed error or `false`.
///
/// Compile-time guarantees, not testable at run time: a `SecretKey` cannot be
/// passed where a `PublicKey` or `Signature` is expected (distinct types), it
/// cannot be copied, printed, string-interpolated or encoded (`~Copyable`, no
/// `CustomStringConvertible`/`Encodable`), and parameter sets and hash
/// functions are enums, never integers.
final class MisuseTests: XCTestCase {
    let message = Array("message".utf8)

    func assertError<T>(_ kind: FastSLHDSAError.Kind, _ body: () throws -> T, file: StaticString = #filePath, line: UInt = #line) {
        do {
            _ = try body()
            XCTFail("expected \(kind)", file: file, line: line)
        } catch let error as FastSLHDSAError {
            XCTAssertEqual(error.kind, kind, "\(error)", file: file, line: line)
            XCTAssertLessThan(error.status, 0, file: file, line: line)
            XCTAssertFalse(error.message.isEmpty, file: file, line: line)
        } catch {
            XCTFail("unexpected \(error)", file: file, line: line)
        }
    }

    func testWrongLengths() throws {
        assertError(.badLength) { try PublicKey(parameterSet: .sha2_128s, rawRepresentation: [UInt8](repeating: 1, count: 31)) }
        assertError(.badLength) { try PublicKey(parameterSet: .sha2_128s, rawRepresentation: [UInt8](repeating: 1, count: 64)) }
        assertError(.badLength) { _ = try SecretKey(parameterSet: .sha2_128s, rawRepresentation: [UInt8](repeating: 1, count: 63)) }
        assertError(.badLength) { _ = try SecretKey(parameterSet: .sha2_192s, rawRepresentation: [UInt8](repeating: 1, count: 64)) }
        assertError(.badLength) { try Signature(parameterSet: .sha2_128s, rawRepresentation: [UInt8](repeating: 0, count: 7855)) }
        assertError(.badLength) { _ = try FastSLHDSA.generateKey(.sha2_128s, fromSeed: [UInt8](repeating: 0, count: 47)) }
        assertError(.badLength) { _ = try FastSLHDSA.generateKey(.sha2_128s, fromSeed: [UInt8]()) }
    }

    func testInconsistentSecretKey() throws {
        let pair = try FastSLHDSA.generateKey()
        var bytes = pair.secretKey.exportedBytes()
        bytes[bytes.count - 1] ^= 1
        assertError(.keyInconsistent) { _ = try SecretKey(parameterSet: .sha2_128s, rawRepresentation: bytes) }
        // A SHA2 key read as the SHAKE set of the same size does not match its PK.root.
        assertError(.keyInconsistent) { _ = try SecretKey(parameterSet: .shake_128s, rawRepresentation: pair.secretKey.exportedBytes()) }
    }

    func testVerifyFalseNotThrow() throws {
        let pair = try FastSLHDSA.generateKey()
        let context: [UInt8] = [1]
        let signature = try FastSLHDSA.sign(message, using: pair.secretKey, context: context)
        let publicKey = pair.publicKey
        XCTAssertTrue(try FastSLHDSA.isValidSignature(signature, for: message, publicKey: publicKey, context: context))
        var tampered = signature.rawRepresentation
        tampered[100] ^= 0x40
        XCTAssertFalse(try FastSLHDSA.isValidSignature(bytes: tampered, for: message, publicKey: publicKey, context: context))
        XCTAssertFalse(try FastSLHDSA.isValidSignature(signature, for: Array("massage".utf8), publicKey: publicKey, context: context))
        XCTAssertFalse(try FastSLHDSA.isValidSignature(signature, for: message, publicKey: publicKey, context: [2]))
        XCTAssertFalse(try FastSLHDSA.isValidSignature(signature, for: message, publicKey: publicKey))
        XCTAssertFalse(try FastSLHDSA.isValidSignature(bytes: signature.rawRepresentation.dropLast(), for: message, publicKey: publicKey, context: context))
        XCTAssertFalse(try FastSLHDSA.isValidSignature(bytes: signature.rawRepresentation + [0], for: message, publicKey: publicKey, context: context))
        XCTAssertFalse(try FastSLHDSA.isValidSignature(bytes: [UInt8](), for: message, publicKey: publicKey, context: context))
        let other = try FastSLHDSA.generateKey()
        XCTAssertFalse(try FastSLHDSA.isValidSignature(signature, for: message, publicKey: other.publicKey, context: context))
        // The same public key bytes under another parameter set of equal sizes.
        let swapped = try PublicKey(parameterSet: .shake_128s, rawRepresentation: publicKey.rawRepresentation)
        XCTAssertFalse(try FastSLHDSA.isValidSignature(signature, for: message, publicKey: swapped, context: context))
        // A signature of another parameter set is invalid, not an error.
        let fast = try FastSLHDSA.generateKey(.sha2_128f)
        let fastSignature = try FastSLHDSA.sign(message, using: fast.secretKey)
        XCTAssertFalse(try FastSLHDSA.isValidSignature(fastSignature, for: message, publicKey: publicKey))
    }

    func testContextBounds() throws {
        let pair = try FastSLHDSA.generateKey()
        let longest = [UInt8](repeating: 7, count: 255)
        let tooLong = [UInt8](repeating: 7, count: 256)
        let signature = try FastSLHDSA.sign(message, using: pair.secretKey, context: longest)
        XCTAssertTrue(try FastSLHDSA.isValidSignature(signature, for: message, publicKey: pair.publicKey, context: longest))
        assertError(.contextTooLong) { try FastSLHDSA.sign(self.message, using: pair.secretKey, context: tooLong) }
        assertError(.contextTooLong) { try FastSLHDSA.signDeterministic(self.message, using: pair.secretKey, context: tooLong) }
        assertError(.contextTooLong) { try FastSLHDSA.signPreHashed(self.message, hash: .sha2_256, using: pair.secretKey, context: tooLong) }
        assertError(.contextTooLong) {
            try FastSLHDSA.isValidSignature(signature, for: self.message, publicKey: pair.publicKey, context: tooLong)
        }
        assertError(.contextTooLong) {
            try FastSLHDSA.isValidSignature(bytes: [UInt8](), for: self.message, publicKey: pair.publicKey, context: tooLong)
        }
        let signer = try Signer(pair.secretKey, threads: 1, cacheLayers: 0)
        assertError(.contextTooLong) { try signer.sign(self.message, context: tooLong) }
        XCTAssertTrue(try pair.publicKey.isValidSignature(try signer.sign(message, context: longest), for: message, context: longest))
    }

    func testSignerArguments() throws {
        let pair = try FastSLHDSA.generateKey(.sha2_128f)
        assertError(.badThreadCount) { try Signer(pair.secretKey, threads: -1) }
        assertError(.badThreadCount) { try Signer(pair.secretKey, threads: 17) }
        assertError(.badParameter) { try Signer(pair.secretKey, cacheLayers: -1) }
        assertError(.badParameter) { try Signer(pair.secretKey, cacheLayers: 3) }
        XCTAssertNoThrow(try Signer(pair.secretKey, threads: 16, cacheLayers: 2))
    }

    func testUseAfterClose() throws {
        let pair = try FastSLHDSA.generateKey(.sha2_128f)
        let signer = try Signer(pair.secretKey, threads: 2, cacheLayers: 2)
        XCTAssertFalse(signer.isClosed)
        _ = try signer.sign(message)
        signer.close()
        XCTAssertTrue(signer.isClosed)
        signer.close()
        assertError(.signerClosed) { try signer.sign(self.message) }
        assertError(.signerClosed) { try signer.signDeterministic(self.message) }
        assertError(.signerClosed) { try signer.signPreHashed(self.message, hash: .sha2_256) }
        assertError(.signerClosed) { try signer.signPreHashedDeterministic(self.message, hash: .sha2_256) }
        XCTAssertEqual(signer.publicKey, pair.publicKey)
    }

    /// Calls on one signer from many threads are serialised; every one succeeds.
    func testConcurrentUseOfOneSigner() throws {
        let pair = try FastSLHDSA.generateKey(.sha2_128f)
        let signer = try Signer(pair.secretKey, threads: 2, cacheLayers: 1)
        let publicKey = pair.publicKey
        let workers = 8
        let rounds = 4
        let results = Results()
        DispatchQueue.concurrentPerform(iterations: workers) { worker in
            for round in 0..<rounds {
                let message = Array("worker \(worker) round \(round)".utf8)
                do {
                    let signature = try signer.sign(message)
                    results.record(try publicKey.isValidSignature(signature, for: message))
                } catch {
                    results.record(false)
                }
            }
        }
        XCTAssertEqual(results.values.count, workers * rounds)
        XCTAssertTrue(results.values.allSatisfy { $0 })
        // close() while others sign: each call either signs or reports the signer closed.
        let closing = Results()
        let message = self.message
        DispatchQueue.concurrentPerform(iterations: workers) { worker in
            if worker == 0 {
                signer.close()
                return
            }
            do {
                closing.record(try publicKey.isValidSignature(try signer.sign(message), for: message))
            } catch let error as FastSLHDSAError {
                closing.record(error.kind == .signerClosed)
            } catch {
                closing.record(false)
            }
        }
        XCTAssertTrue(closing.values.allSatisfy { $0 })
        XCTAssertTrue(signer.isClosed)
    }

    func testErrorDescriptionCarriesLibraryText() throws {
        do {
            _ = try PublicKey(parameterSet: .sha2_128s, rawRepresentation: [UInt8]())
            XCTFail("expected an error")
        } catch {
            XCTAssertEqual(error.kind, .badLength)
            XCTAssertEqual(error.status, -3)
            XCTAssertTrue(error.description.contains("32 bytes"), error.description)
        }
    }
}

final class Results: @unchecked Sendable {
    private let lock = NSLock()
    private var stored: [Bool] = []

    func record(_ value: Bool) {
        lock.lock()
        stored.append(value)
        lock.unlock()
    }

    var values: [Bool] {
        lock.lock()
        defer { lock.unlock() }
        return stored
    }
}
