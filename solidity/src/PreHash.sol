// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity ^0.8.24;

/// @title PreHash
/// @notice The pre-hash functions of HashSLH-DSA (FIPS 205 section 10.2). Each
/// identifier is the last arc of the function's OID 2.16.840.1.101.3.4.2.x, so
/// the DER encoding of the OID is OID_PREFIX followed by the identifier byte.
library PreHash {
    uint8 internal constant SHA2_256 = 1;
    uint8 internal constant SHA2_384 = 2;
    uint8 internal constant SHA2_512 = 3;
    uint8 internal constant SHA2_224 = 4;
    uint8 internal constant SHA2_512_224 = 5;
    uint8 internal constant SHA2_512_256 = 6;
    uint8 internal constant SHA3_224 = 7;
    uint8 internal constant SHA3_256 = 8;
    uint8 internal constant SHA3_384 = 9;
    uint8 internal constant SHA3_512 = 10;
    uint8 internal constant SHAKE_128 = 11;
    uint8 internal constant SHAKE_256 = 12;

    /// DER tag 0x06, length 9, then the eight bytes of 2.16.840.1.101.3.4.2.
    bytes10 internal constant OID_PREFIX = 0x06096086480165030402;
    uint256 internal constant OID_BYTES = 11;

    /// Digest length of a pre-hash function in bytes, 0 for an unknown one.
    /// SHAKE128 and SHAKE256 are used with 256 and 512 output bits.
    function digestBytes(uint8 preHash) internal pure returns (uint256) {
        if (preHash == SHA2_256 || preHash == SHA2_512_256 || preHash == SHA3_256 || preHash == SHAKE_128) {
            return 32;
        }
        if (preHash == SHA2_384 || preHash == SHA3_384) return 48;
        if (preHash == SHA2_512 || preHash == SHA3_512 || preHash == SHAKE_256) return 64;
        if (preHash == SHA2_224 || preHash == SHA2_512_224 || preHash == SHA3_224) return 28;
        return 0;
    }

    /// The 11-byte DER encoding of the function's OID.
    function oid(uint8 preHash) internal pure returns (bytes11) {
        assert(digestBytes(preHash) != 0);
        return bytes11(OID_PREFIX) | (bytes11(bytes1(preHash)) >> 80);
    }
}
