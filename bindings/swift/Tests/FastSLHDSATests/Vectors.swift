import FastSLHDSA
import Foundation

/// The NIST ACVP vectors of vectors/acvp (FIPS 205), read through Foundation.
enum Vectors {
    /// vectors/acvp of this checkout, or $FASTSLHDSA_VECTORS.
    static var directory: URL {
        if let override = ProcessInfo.processInfo.environment["FASTSLHDSA_VECTORS"] {
            return URL(fileURLWithPath: override)
        }
        // bindings/swift/Tests/FastSLHDSATests/Vectors.swift -> repository root.
        var url = URL(fileURLWithPath: #filePath)
        for _ in 0..<5 { url.deleteLastPathComponent() }
        return url.appendingPathComponent("vectors/acvp")
    }

    /// Whether every parameter set runs its ACVP signing vectors, not only SHA2-128s.
    static var full: Bool {
        ProcessInfo.processInfo.environment["FASTSLHDSA_KAT"] == "full"
    }

    struct File<Test: Decodable>: Decodable {
        let testGroups: [Group<Test>]
    }

    struct Group<Test: Decodable>: Decodable {
        let parameterSet: String
        let deterministic: Bool?
        let signatureInterface: String?
        let preHash: String?
        let tests: [Test]
    }

    struct KeyGen: Decodable {
        let tcId: Int
        let skSeed: String
        let skPrf: String
        let pkSeed: String
        let sk: String
        let pk: String
    }

    struct SigGen: Decodable {
        let tcId: Int
        let sk: String
        let pk: String
        let message: String
        let context: String?
        let hashAlg: String?
        let signature: String
    }

    struct SigVer: Decodable {
        let tcId: Int
        let testPassed: Bool
        let pk: String
        let message: String
        let context: String?
        let hashAlg: String?
        let signature: String
    }

    static func load<Test: Decodable>(_ mode: String, _ set: ParameterSet, as _: Test.Type) throws -> [Group<Test>] {
        let url = directory.appendingPathComponent(mode).appendingPathComponent("\(set.name).json")
        let data = try Data(contentsOf: url)
        return try JSONDecoder().decode(File<Test>.self, from: data).testGroups
    }

    static func preHash(named name: String) -> PreHash? {
        let table: [String: PreHash] = [
            "SHA2-224": .sha2_224, "SHA2-256": .sha2_256, "SHA2-384": .sha2_384, "SHA2-512": .sha2_512,
            "SHA2-512/224": .sha2_512_224, "SHA2-512/256": .sha2_512_256,
            "SHA3-224": .sha3_224, "SHA3-256": .sha3_256, "SHA3-384": .sha3_384, "SHA3-512": .sha3_512,
            "SHAKE-128": .shake128, "SHAKE-256": .shake256,
        ]
        return table[name]
    }
}

func hex(_ text: String) -> [UInt8] {
    precondition(text.utf8.count % 2 == 0, "hex of odd length")
    var bytes: [UInt8] = []
    bytes.reserveCapacity(text.utf8.count / 2)
    var index = text.startIndex
    while index < text.endIndex {
        let next = text.index(index, offsetBy: 2)
        bytes.append(UInt8(text[index..<next], radix: 16)!)
        index = next
    }
    return bytes
}
