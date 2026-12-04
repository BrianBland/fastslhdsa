// The ACVP check of an installed package: built by scripts/test-installed in a
// fresh consumer package that depends on fastslhdsa by its git URL.
//   KATCheck <vectors/acvp directory>
import FastSLHDSA
import Foundation

struct Group<Test: Decodable>: Decodable {
    let parameterSet: String
    let deterministic: Bool?
    let signatureInterface: String?
    let preHash: String?
    let tests: [Test]
}

struct File<Test: Decodable>: Decodable { let testGroups: [Group<Test>] }

struct Case: Decodable {
    let tcId: Int
    let skSeed: String?
    let skPrf: String?
    let pkSeed: String?
    let sk: String?
    let pk: String
    let message: String?
    let context: String?
    let hashAlg: String?
    let signature: String?
    let testPassed: Bool?
}

let preHashes: [String: PreHash] = [
    "SHA2-224": .sha2_224, "SHA2-256": .sha2_256, "SHA2-384": .sha2_384, "SHA2-512": .sha2_512,
    "SHA2-512/224": .sha2_512_224, "SHA2-512/256": .sha2_512_256,
    "SHA3-224": .sha3_224, "SHA3-256": .sha3_256, "SHA3-384": .sha3_384, "SHA3-512": .sha3_512,
    "SHAKE-128": .shake128, "SHAKE-256": .shake256,
]

func hex(_ text: String?) -> [UInt8] {
    let characters = Array((text ?? "").utf8)
    precondition(characters.count % 2 == 0, "hex of odd length")
    return stride(from: 0, to: characters.count, by: 2).map {
        UInt8(String(decoding: characters[$0..<$0 + 2], as: UTF8.self), radix: 16)!
    }
}

var failures = 0
@MainActor
func expect(_ condition: Bool, _ what: @autoclosure () -> String) {
    if !condition {
        failures += 1
        print("FAIL \(what())")
    }
}

guard CommandLine.arguments.count == 2 else {
    print("usage: KATCheck <vectors/acvp directory>")
    exit(2)
}
let directory = URL(fileURLWithPath: CommandLine.arguments[1])
func load(_ mode: String, _ set: ParameterSet) throws -> [Group<Case>] {
    let url = directory.appendingPathComponent(mode).appendingPathComponent("\(set.name).json")
    return try JSONDecoder().decode(File<Case>.self, from: Data(contentsOf: url)).testGroups
}

let set = ParameterSet.default
var counts = (keyGen: 0, sigGen: 0, sigVer: 0, roundTrip: 0)
for group in try load("keyGen", set) {
    for test in group.tests {
        let pair = try FastSLHDSA.generateKey(set, fromSeed: hex(test.skSeed) + hex(test.skPrf) + hex(test.pkSeed))
        expect(pair.publicKey.rawRepresentation == hex(test.pk), "keyGen tcId \(test.tcId) pk")
        expect(pair.secretKey.exportedBytes() == hex(test.sk), "keyGen tcId \(test.tcId) sk")
        counts.keyGen += 1
    }
}
for group in try load("sigGen", set) where group.signatureInterface == "external" && group.deterministic == true {
    for test in group.tests {
        let key = try SecretKey(parameterSet: set, rawRepresentation: hex(test.sk))
        let signature: Signature
        if group.preHash == "preHash" {
            signature = try FastSLHDSA.signPreHashedDeterministic(
                hex(test.message), hash: preHashes[test.hashAlg!]!, using: key, context: hex(test.context))
        } else {
            signature = try FastSLHDSA.signDeterministic(hex(test.message), using: key, context: hex(test.context))
        }
        expect(signature.rawRepresentation == hex(test.signature), "sigGen tcId \(test.tcId)")
        counts.sigGen += 1
    }
}
for group in try load("sigVer", set) where group.signatureInterface == "external" {
    for test in group.tests {
        let key = try PublicKey(parameterSet: set, rawRepresentation: hex(test.pk))
        let valid: Bool
        if group.preHash == "preHash" {
            valid = try FastSLHDSA.isValidPreHashedSignature(
                bytes: hex(test.signature), for: hex(test.message), hash: preHashes[test.hashAlg!]!,
                publicKey: key, context: hex(test.context))
        } else {
            valid = try FastSLHDSA.isValidSignature(
                bytes: hex(test.signature), for: hex(test.message), publicKey: key, context: hex(test.context))
        }
        expect(valid == test.testPassed, "sigVer tcId \(test.tcId)")
        counts.sigVer += 1
    }
}
let message = Array("installed package".utf8)
for set in ParameterSet.allCases {
    let pair = try FastSLHDSA.generateKey(set)
    let signature = try FastSLHDSA.sign(message, using: pair.secretKey)
    expect(try pair.publicKey.isValidSignature(signature, for: message), "\(set) round trip")
    expect(!(try pair.publicKey.isValidSignature(signature, for: [UInt8]())), "\(set) wrong message")
    counts.roundTrip += 1
}
do {
    _ = try PublicKey(parameterSet: .sha2_128s, rawRepresentation: [UInt8](repeating: 0, count: 31))
    expect(false, "short public key accepted")
} catch {
    expect(error.kind == .badLength, "short public key: \(error)")
}
expect(counts.keyGen >= 10 && counts.sigGen >= 19 && counts.sigVer >= 28, "vector counts \(counts)")
print("fastslhdsa \(NativeLibrary.version) (\(NativeLibrary.cpuVariant)): keyGen \(counts.keyGen), sigGen \(counts.sigGen), sigVer \(counts.sigVer), round trips \(counts.roundTrip), failures \(failures)")
exit(failures == 0 ? 0 : 1)
