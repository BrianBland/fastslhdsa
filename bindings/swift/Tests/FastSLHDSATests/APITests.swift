import CFastSLHDSA
import FastSLHDSA
import Foundation
import XCTest

final class APITests: XCTestCase {
    let message = Array("attack at dawn".utf8)

    func testABIAndMetadata() throws {
        XCTAssertEqual(NativeLibrary.abiVersion, NativeLibrary.expectedABIVersion)
        XCTAssertEqual(NativeLibrary.expectedABIVersion, Int32(FASTSLHDSA_ABI_VERSION))
        XCTAssertEqual(NativeLibrary.version, String(cString: fastslhdsa_version()))
        XCTAssertFalse(NativeLibrary.cpuVariant.isEmpty)
        XCTAssertEqual(ParameterSet.default, .sha2_128s)
        XCTAssertEqual(ParameterSet.allCases.count, 12)
        XCTAssertEqual(PreHash.allCases.count, 12)
        XCTAssertEqual(ParameterSet.sha2_128s.name, "SLH-DSA-SHA2-128s")
        XCTAssertEqual(ParameterSet.sha2_128s.publicKeyBytes, 32)
        XCTAssertEqual(ParameterSet.sha2_128s.secretKeyBytes, 64)
        XCTAssertEqual(ParameterSet.sha2_128s.seedBytes, 48)
        XCTAssertEqual(ParameterSet.sha2_128s.signatureBytes, 7856)
        XCTAssertEqual(ParameterSet.shake_256f.signatureBytes, 49856)
        for set in ParameterSet.allCases {
            XCTAssertEqual(ParameterSet(name: set.name), set)
            XCTAssertEqual(set.description, set.name)
        }
        XCTAssertNil(ParameterSet(name: "SLH-DSA-SHA2-128"))
        XCTAssertNil(ParameterSet(name: ""))
    }

    /// Every API on the default set; a sign / verify / signer round trip on the others.
    func testRoundTripEverySet() throws {
        try fullRoundTrip(.default)
        for set in ParameterSet.allCases where set != .default {
            let pair = try FastSLHDSA.generateKey(set)
            XCTAssertEqual(pair.secretKey.publicKey, pair.publicKey)
            let context = Array("ctx".utf8)
            let hedged = try FastSLHDSA.sign(message, using: pair.secretKey, context: context)
            XCTAssertEqual(hedged.parameterSet, set)
            XCTAssertEqual(hedged.rawRepresentation.count, set.signatureBytes)
            XCTAssertTrue(try pair.publicKey.isValidSignature(hedged, for: message, context: context), "\(set)")
            XCTAssertFalse(try pair.publicKey.isValidSignature(hedged, for: message), "\(set)")
            let signer = try Signer(pair.secretKey, threads: 2, cacheLayers: 0)
            let deterministic = try signer.signDeterministic(message)
            XCTAssertTrue(try pair.publicKey.isValidSignature(deterministic, for: message), "\(set)")
            XCTAssertEqual(signer.publicKey, pair.publicKey)
        }
    }

    func fullRoundTrip(_ set: ParameterSet) throws {
        let pair = try FastSLHDSA.generateKey(set)
        let publicKey = pair.publicKey
        let secretKey = pair.secretKey
        XCTAssertEqual(secretKey.publicKey, publicKey)
        let context = Array("ctx".utf8)
        let hedged = try FastSLHDSA.sign(message, using: secretKey, context: context)
        XCTAssertTrue(try FastSLHDSA.isValidSignature(hedged, for: message, publicKey: publicKey, context: context))
        XCTAssertFalse(try FastSLHDSA.isValidSignature(hedged, for: message, publicKey: publicKey))
        let deterministic = try FastSLHDSA.signDeterministic(Data(message), using: secretKey)
        XCTAssertEqual(deterministic, try FastSLHDSA.signDeterministic(message, using: secretKey))
        XCTAssertTrue(try publicKey.isValidSignature(deterministic, for: message))
        let prehashed = try FastSLHDSA.signPreHashed(message, hash: .sha2_256, using: secretKey)
        XCTAssertTrue(try FastSLHDSA.isValidPreHashedSignature(prehashed, for: message, hash: .sha2_256, publicKey: publicKey))
        XCTAssertFalse(try FastSLHDSA.isValidPreHashedSignature(prehashed, for: message, hash: .sha3_256, publicKey: publicKey))
        XCTAssertFalse(try FastSLHDSA.isValidSignature(prehashed, for: message, publicKey: publicKey))
        let signer = try Signer(secretKey, threads: 2, cacheLayers: 1)
        XCTAssertEqual(signer.publicKey, publicKey)
        XCTAssertEqual(try signer.signDeterministic(message), deterministic)
        XCTAssertTrue(try publicKey.isValidSignature(try signer.sign(message), for: message))
        XCTAssertEqual(
            try signer.signPreHashedDeterministic(message, hash: .shake256),
            try FastSLHDSA.signPreHashedDeterministic(message, hash: .shake256, using: secretKey))
        signer.close()
    }

    func testHedgedSignaturesDifferAndVerify() throws {
        let pair = try FastSLHDSA.generateKey()
        let first = try FastSLHDSA.sign(message, using: pair.secretKey)
        let second = try FastSLHDSA.sign(message, using: pair.secretKey)
        XCTAssertNotEqual(first, second)
        XCTAssertTrue(try pair.publicKey.isValidSignature(first, for: message))
        XCTAssertTrue(try pair.publicKey.isValidSignature(second, for: message))
        let signer = try Signer(pair.secretKey, threads: 1, cacheLayers: 0)
        let third = try signer.sign(message)
        let fourth = try signer.sign(message)
        XCTAssertNotEqual(third, fourth)
        XCTAssertTrue(try pair.publicKey.isValidSignature(third, for: message))
        XCTAssertTrue(try pair.publicKey.isValidSignature(fourth, for: message))
    }

    func testByteInputKinds() throws {
        let pair = try FastSLHDSA.generateKey()
        let fromArray = try FastSLHDSA.signDeterministic(message, using: pair.secretKey)
        let fromData = try FastSLHDSA.signDeterministic(Data(message), using: pair.secretKey, context: Data())
        let fromPointer = try message.withUnsafeBytes { raw in
            try FastSLHDSA.signDeterministic(raw, using: pair.secretKey, context: UnsafeRawBufferPointer(start: nil, count: 0))
        }
        XCTAssertEqual(fromArray, fromData)
        XCTAssertEqual(fromArray, fromPointer)
        let empty = try FastSLHDSA.sign([UInt8](), using: pair.secretKey)
        XCTAssertTrue(try pair.publicKey.isValidSignature(empty, for: Data()))
        let copy = try Signature(parameterSet: .sha2_128s, rawRepresentation: fromArray.dataRepresentation)
        XCTAssertEqual(copy, fromArray)
        let publicCopy = try PublicKey(parameterSet: .sha2_128s, rawRepresentation: pair.publicKey.dataRepresentation)
        XCTAssertEqual(publicCopy, pair.publicKey)
        let secretCopy = try SecretKey(parameterSet: .sha2_128s, rawRepresentation: pair.secretKey.exportedBytes())
        XCTAssertEqual(try FastSLHDSA.signDeterministic(message, using: secretCopy), fromArray)
        secretCopy.withUnsafeBytes { XCTAssertEqual($0.count, 64) }
        secretCopy.zeroize()
    }

    func testAsync() async throws {
        let pair = try FastSLHDSA.generateKey()
        let signature = try await FastSLHDSA.sign(message, using: pair.secretKey, context: [1, 2, 3])
        let valid = try await FastSLHDSA.isValidSignature(signature, for: message, publicKey: pair.publicKey, context: [1, 2, 3])
        XCTAssertTrue(valid)
        let signer = try Signer(pair.secretKey, threads: 1, cacheLayers: 0)
        let deterministic = try await signer.signDeterministic(message)
        let expected = try await FastSLHDSA.signDeterministic(message, using: pair.secretKey)
        XCTAssertEqual(deterministic, expected)
        let prehashed = try await signer.signPreHashed(message, hash: .sha2_512)
        let prehashedValid = try await FastSLHDSA.isValidPreHashedSignature(
            prehashed, for: message, hash: .sha2_512, publicKey: pair.publicKey)
        XCTAssertTrue(prehashedValid)
    }

    /// Signatures of the binding verify with the C library and the other way round.
    func testCrossCheckWithCLibrary() throws {
        let pair = try FastSLHDSA.generateKey()
        let secret = pair.secretKey.exportedBytes()
        let publicKey = pair.publicKey.rawRepresentation
        let context: [UInt8] = [9, 8, 7]
        let signature = try FastSLHDSA.sign(message, using: pair.secretKey, context: context).rawRepresentation
        XCTAssertEqual(
            fastslhdsa_verify(1, publicKey, publicKey.count, message, message.count, context, context.count, signature, signature.count),
            0)
        var direct = [UInt8](repeating: 0, count: Int(FASTSLHDSA_SHA2_128S_SIGNATURE_BYTES))
        var length = 0
        XCTAssertEqual(
            fastslhdsa_sign_deterministic(1, secret, secret.count, message, message.count, context, context.count, &direct, direct.count, &length),
            0)
        XCTAssertEqual(length, direct.count)
        XCTAssertTrue(try FastSLHDSA.isValidSignature(bytes: direct, for: message, publicKey: pair.publicKey, context: context))
        XCTAssertEqual(try FastSLHDSA.signDeterministic(message, using: pair.secretKey, context: context).rawRepresentation, direct)
        XCTAssertEqual(try Signer(pair.secretKey, threads: 1, cacheLayers: 0).signDeterministic(message, context: context).rawRepresentation, direct)
    }
}
