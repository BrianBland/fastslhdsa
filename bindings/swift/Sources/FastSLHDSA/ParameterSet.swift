import CFastSLHDSA

/// The twelve SLH-DSA parameter sets of FIPS 205 (table 2).
///
/// `ParameterSet.default` is SLH-DSA-SHA2-128s: small signatures, the fastest
/// verification, and the set this library is tuned for.
public enum ParameterSet: CaseIterable, Sendable, Hashable, CustomStringConvertible {
    case sha2_128s
    case sha2_128f
    case sha2_192s
    case sha2_192f
    case sha2_256s
    case sha2_256f
    case shake_128s
    case shake_128f
    case shake_192s
    case shake_192f
    case shake_256s
    case shake_256f

    /// SLH-DSA-SHA2-128s.
    public static let `default`: ParameterSet = .sha2_128s

    /// The FIPS 205 name, such as "SLH-DSA-SHA2-128s".
    public var name: String {
        String(cString: fastslhdsa_param_name(cValue))
    }

    /// The set named exactly name ("SLH-DSA-SHA2-128s" ...), or nil.
    public init?(name: String) {
        let value: Int32 = name.utf8CString.withUnsafeBufferPointer { buffer in
            // utf8CString ends with a NUL the library must not see.
            fastslhdsa_param_from_name(buffer.baseAddress, buffer.count - 1)
        }
        guard let set = ParameterSet.allCases.first(where: { $0.cValue == value }) else {
            return nil
        }
        self = set
    }

    /// Bytes of a public key (2n).
    public var publicKeyBytes: Int { fastslhdsa_public_key_bytes(cValue) }
    /// Bytes of a secret key (4n).
    public var secretKeyBytes: Int { fastslhdsa_secret_key_bytes(cValue) }
    /// Bytes of a signature.
    public var signatureBytes: Int { fastslhdsa_signature_bytes(cValue) }
    /// Bytes of a key generation seed SK.seed || SK.prf || PK.seed (3n).
    public var seedBytes: Int { fastslhdsa_seed_bytes(cValue) }

    public var description: String { name }

    /// The C ABI value (FASTSLHDSA_SHA2_128S = 1 ...).
    var cValue: Int32 {
        switch self {
        case .sha2_128s: return 1
        case .sha2_128f: return 2
        case .sha2_192s: return 3
        case .sha2_192f: return 4
        case .sha2_256s: return 5
        case .sha2_256f: return 6
        case .shake_128s: return 7
        case .shake_128f: return 8
        case .shake_192s: return 9
        case .shake_192f: return 10
        case .shake_256s: return 11
        case .shake_256f: return 12
        }
    }
}

/// The hash functions of HashSLH-DSA (FIPS 205 section 10.2). The library
/// hashes the message itself, so a digest of the wrong function or length
/// cannot be passed.
public enum PreHash: CaseIterable, Sendable, Hashable {
    case sha2_256
    case sha2_384
    case sha2_512
    case sha2_224
    case sha2_512_224
    case sha2_512_256
    case sha3_224
    case sha3_256
    case sha3_384
    case sha3_512
    case shake128
    case shake256

    /// The C ABI value: the last arc of the function's OID 2.16.840.1.101.3.4.2.x.
    var cValue: Int32 {
        switch self {
        case .sha2_256: return 1
        case .sha2_384: return 2
        case .sha2_512: return 3
        case .sha2_224: return 4
        case .sha2_512_224: return 5
        case .sha2_512_256: return 6
        case .sha3_224: return 7
        case .sha3_256: return 8
        case .sha3_384: return 9
        case .sha3_512: return 10
        case .shake128: return 11
        case .shake256: return 12
        }
    }
}
