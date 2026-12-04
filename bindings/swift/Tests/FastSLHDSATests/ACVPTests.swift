import FastSLHDSA
import XCTest

/// NIST ACVP vectors through the Swift API: keyGen of every set; sigGen
/// (deterministic, external interface) and sigVer of SHA2-128s, every set with
/// FASTSLHDSA_KAT=full. The internal interface and caller-supplied randomness
/// are not part of this API; hedged sigGen vectors are checked by verification.
final class ACVPTests: XCTestCase {
    var signingSets: [ParameterSet] {
        Vectors.full ? ParameterSet.allCases : [.sha2_128s]
    }

    func testKeyGenEverySet() throws {
        var count = 0
        for set in ParameterSet.allCases {
            for group in try Vectors.load("keyGen", set, as: Vectors.KeyGen.self) {
                XCTAssertEqual(group.parameterSet, set.name)
                for test in group.tests {
                    let seed = hex(test.skSeed) + hex(test.skPrf) + hex(test.pkSeed)
                    let pair = try FastSLHDSA.generateKey(set, fromSeed: seed)
                    XCTAssertEqual(pair.publicKey.rawRepresentation, hex(test.pk), "\(set) tcId \(test.tcId)")
                    XCTAssertEqual(pair.secretKey.exportedBytes(), hex(test.sk), "\(set) tcId \(test.tcId)")
                    count += 1
                }
            }
        }
        XCTAssertGreaterThanOrEqual(count, 12 * 10)
    }

    func testSigGen() throws {
        var deterministic = 0
        var hedged = 0
        for set in signingSets {
            for group in try Vectors.load("sigGen", set, as: Vectors.SigGen.self) where group.signatureInterface == "external" {
                for test in group.tests {
                    let secretKey = try SecretKey(parameterSet: set, rawRepresentation: hex(test.sk))
                    XCTAssertEqual(secretKey.publicKey.rawRepresentation, hex(test.pk))
                    let message = hex(test.message)
                    let context = hex(test.context ?? "")
                    let expected = hex(test.signature)
                    let hash = group.preHash == "preHash" ? try XCTUnwrap(Vectors.preHash(named: test.hashAlg ?? "")) : nil
                    if group.deterministic == true {
                        let signature: Signature
                        if let hash {
                            signature = try FastSLHDSA.signPreHashedDeterministic(message, hash: hash, using: secretKey, context: context)
                        } else {
                            signature = try FastSLHDSA.signDeterministic(message, using: secretKey, context: context)
                        }
                        XCTAssertEqual(signature.rawRepresentation, expected, "\(set) tcId \(test.tcId)")
                        deterministic += 1
                    } else {
                        let valid: Bool
                        if let hash {
                            valid = try FastSLHDSA.isValidPreHashedSignature(
                                bytes: expected, for: message, hash: hash, publicKey: secretKey.publicKey, context: context)
                        } else {
                            valid = try FastSLHDSA.isValidSignature(
                                bytes: expected, for: message, publicKey: secretKey.publicKey, context: context)
                        }
                        XCTAssertTrue(valid, "\(set) tcId \(test.tcId)")
                        hedged += 1
                    }
                }
            }
        }
        XCTAssertGreaterThanOrEqual(deterministic, 19)
        XCTAssertGreaterThanOrEqual(hedged, 19)
    }

    func testSigVer() throws {
        var passed = 0
        var failed = 0
        for set in signingSets {
            for group in try Vectors.load("sigVer", set, as: Vectors.SigVer.self) where group.signatureInterface == "external" {
                for test in group.tests {
                    let publicKey = try PublicKey(parameterSet: set, rawRepresentation: hex(test.pk))
                    let message = hex(test.message)
                    let context = hex(test.context ?? "")
                    let signature = hex(test.signature)
                    let valid: Bool
                    if group.preHash == "preHash" {
                        let hash = try XCTUnwrap(Vectors.preHash(named: test.hashAlg ?? ""))
                        valid = try FastSLHDSA.isValidPreHashedSignature(
                            bytes: signature, for: message, hash: hash, publicKey: publicKey, context: context)
                    } else {
                        valid = try FastSLHDSA.isValidSignature(bytes: signature, for: message, publicKey: publicKey, context: context)
                    }
                    XCTAssertEqual(valid, test.testPassed, "\(set) tcId \(test.tcId)")
                    if test.testPassed { passed += 1 } else { failed += 1 }
                }
            }
        }
        XCTAssertGreaterThan(passed, 0)
        XCTAssertGreaterThan(failed, 0)
    }
}
