// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity ^0.8.24;

/// @title Sha512Reference
/// @notice SHA-512 (FIPS 180-4) written for clarity, not gas. The optimised
/// verifiers carry their own SHA-512 and are checked against this one.
library Sha512Reference {
    uint256 internal constant BLOCK_BYTES = 128;
    uint256 internal constant DIGEST_BYTES = 64;
    uint256 internal constant LENGTH_FIELD_BYTES = 16;
    uint256 internal constant ROUNDS = 80;
    uint256 internal constant SCHEDULE_WORDS_LOADED = 16;
    uint256 internal constant STATE_WORDS = 8;
    uint256 internal constant WORD_BYTES = 8;

    function hash(bytes memory message) internal pure returns (bytes memory digest) {
        bytes memory padded = pad(message);
        assert(padded.length % BLOCK_BYTES == 0);
        uint64[8] memory state = initialState();
        uint256 blocks = padded.length / BLOCK_BYTES;
        for (uint256 blockIndex = 0; blockIndex < blocks; blockIndex++) {
            compress(state, padded, blockIndex * BLOCK_BYTES);
        }
        digest = new bytes(DIGEST_BYTES);
        for (uint256 word = 0; word < STATE_WORDS; word++) {
            for (uint256 byteIndex = 0; byteIndex < WORD_BYTES; byteIndex++) {
                digest[word * WORD_BYTES + byteIndex] = bytes1(uint8(state[word] >> (56 - 8 * byteIndex)));
            }
        }
        assert(digest.length == DIGEST_BYTES);
    }

    /// message || 0x80 || zeros || 128-bit big-endian bit length.
    function pad(bytes memory message) internal pure returns (bytes memory padded) {
        uint256 unpadded = message.length + 1 + LENGTH_FIELD_BYTES;
        uint256 total = (unpadded + BLOCK_BYTES - 1) / BLOCK_BYTES * BLOCK_BYTES;
        padded = new bytes(total);
        for (uint256 i = 0; i < message.length; i++) {
            padded[i] = message[i];
        }
        padded[message.length] = 0x80;
        uint256 bitLength = message.length * 8;
        for (uint256 i = 0; i < LENGTH_FIELD_BYTES; i++) {
            padded[total - 1 - i] = bytes1(uint8(bitLength >> (8 * i)));
        }
        assert(padded.length >= message.length + 1 + LENGTH_FIELD_BYTES);
    }

    function compress(uint64[8] memory state, bytes memory padded, uint256 offset) internal pure {
        uint64[80] memory w;
        for (uint256 t = 0; t < SCHEDULE_WORDS_LOADED; t++) {
            w[t] = readWord(padded, offset + t * WORD_BYTES);
        }
        unchecked {
            for (uint256 t = SCHEDULE_WORDS_LOADED; t < ROUNDS; t++) {
                w[t] = smallSigma1(w[t - 2]) + w[t - 7] + smallSigma0(w[t - 15]) + w[t - 16];
            }
        }
        uint64[80] memory k = roundConstants();
        uint64[8] memory v;
        for (uint256 i = 0; i < STATE_WORDS; i++) {
            v[i] = state[i];
        }
        unchecked {
            for (uint256 t = 0; t < ROUNDS; t++) {
                uint64 t1 = v[7] + bigSigma1(v[4]) + choose(v[4], v[5], v[6]) + k[t] + w[t];
                uint64 t2 = bigSigma0(v[0]) + majority(v[0], v[1], v[2]);
                v[7] = v[6];
                v[6] = v[5];
                v[5] = v[4];
                v[4] = v[3] + t1;
                v[3] = v[2];
                v[2] = v[1];
                v[1] = v[0];
                v[0] = t1 + t2;
            }
            for (uint256 i = 0; i < STATE_WORDS; i++) {
                state[i] += v[i];
            }
        }
    }

    function readWord(bytes memory data, uint256 offset) private pure returns (uint64 word) {
        for (uint256 i = 0; i < WORD_BYTES; i++) {
            word = (word << 8) | uint64(uint8(data[offset + i]));
        }
    }

    function rotr(uint64 x, uint256 bits) private pure returns (uint64) {
        return (x >> bits) | (x << uint64(64 - bits));
    }

    function bigSigma0(uint64 x) private pure returns (uint64) {
        return rotr(x, 28) ^ rotr(x, 34) ^ rotr(x, 39);
    }

    function bigSigma1(uint64 x) private pure returns (uint64) {
        return rotr(x, 14) ^ rotr(x, 18) ^ rotr(x, 41);
    }

    function smallSigma0(uint64 x) private pure returns (uint64) {
        return rotr(x, 1) ^ rotr(x, 8) ^ (x >> 7);
    }

    function smallSigma1(uint64 x) private pure returns (uint64) {
        return rotr(x, 19) ^ rotr(x, 61) ^ (x >> 6);
    }

    function choose(uint64 x, uint64 y, uint64 z) private pure returns (uint64) {
        return (x & y) ^ (~x & z);
    }

    function majority(uint64 x, uint64 y, uint64 z) private pure returns (uint64) {
        return (x & y) ^ (x & z) ^ (y & z);
    }

    function initialState() private pure returns (uint64[8] memory) {
        return [
            uint64(0x6a09e667f3bcc908),
            uint64(0xbb67ae8584caa73b),
            uint64(0x3c6ef372fe94f82b),
            uint64(0xa54ff53a5f1d36f1),
            uint64(0x510e527fade682d1),
            uint64(0x9b05688c2b3e6c1f),
            uint64(0x1f83d9abfb41bd6b),
            uint64(0x5be0cd19137e2179)
        ];
    }

    function roundConstants() private pure returns (uint64[80] memory) {
        return [
            uint64(0x428a2f98d728ae22),
            uint64(0x7137449123ef65cd),
            uint64(0xb5c0fbcfec4d3b2f),
            uint64(0xe9b5dba58189dbbc),
            uint64(0x3956c25bf348b538),
            uint64(0x59f111f1b605d019),
            uint64(0x923f82a4af194f9b),
            uint64(0xab1c5ed5da6d8118),
            uint64(0xd807aa98a3030242),
            uint64(0x12835b0145706fbe),
            uint64(0x243185be4ee4b28c),
            uint64(0x550c7dc3d5ffb4e2),
            uint64(0x72be5d74f27b896f),
            uint64(0x80deb1fe3b1696b1),
            uint64(0x9bdc06a725c71235),
            uint64(0xc19bf174cf692694),
            uint64(0xe49b69c19ef14ad2),
            uint64(0xefbe4786384f25e3),
            uint64(0x0fc19dc68b8cd5b5),
            uint64(0x240ca1cc77ac9c65),
            uint64(0x2de92c6f592b0275),
            uint64(0x4a7484aa6ea6e483),
            uint64(0x5cb0a9dcbd41fbd4),
            uint64(0x76f988da831153b5),
            uint64(0x983e5152ee66dfab),
            uint64(0xa831c66d2db43210),
            uint64(0xb00327c898fb213f),
            uint64(0xbf597fc7beef0ee4),
            uint64(0xc6e00bf33da88fc2),
            uint64(0xd5a79147930aa725),
            uint64(0x06ca6351e003826f),
            uint64(0x142929670a0e6e70),
            uint64(0x27b70a8546d22ffc),
            uint64(0x2e1b21385c26c926),
            uint64(0x4d2c6dfc5ac42aed),
            uint64(0x53380d139d95b3df),
            uint64(0x650a73548baf63de),
            uint64(0x766a0abb3c77b2a8),
            uint64(0x81c2c92e47edaee6),
            uint64(0x92722c851482353b),
            uint64(0xa2bfe8a14cf10364),
            uint64(0xa81a664bbc423001),
            uint64(0xc24b8b70d0f89791),
            uint64(0xc76c51a30654be30),
            uint64(0xd192e819d6ef5218),
            uint64(0xd69906245565a910),
            uint64(0xf40e35855771202a),
            uint64(0x106aa07032bbd1b8),
            uint64(0x19a4c116b8d2d0c8),
            uint64(0x1e376c085141ab53),
            uint64(0x2748774cdf8eeb99),
            uint64(0x34b0bcb5e19b48a8),
            uint64(0x391c0cb3c5c95a63),
            uint64(0x4ed8aa4ae3418acb),
            uint64(0x5b9cca4f7763e373),
            uint64(0x682e6ff3d6b2b8a3),
            uint64(0x748f82ee5defb2fc),
            uint64(0x78a5636f43172f60),
            uint64(0x84c87814a1f0ab72),
            uint64(0x8cc702081a6439ec),
            uint64(0x90befffa23631e28),
            uint64(0xa4506cebde82bde9),
            uint64(0xbef9a3f7b2c67915),
            uint64(0xc67178f2e372532b),
            uint64(0xca273eceea26619c),
            uint64(0xd186b8c721c0c207),
            uint64(0xeada7dd6cde0eb1e),
            uint64(0xf57d4f7fee6ed178),
            uint64(0x06f067aa72176fba),
            uint64(0x0a637dc5a2c898a6),
            uint64(0x113f9804bef90dae),
            uint64(0x1b710b35131c471b),
            uint64(0x28db77f523047d84),
            uint64(0x32caab7b40c72493),
            uint64(0x3c9ebe0a15c9bebc),
            uint64(0x431d67c49c100d4c),
            uint64(0x4cc5d4becb3e42b6),
            uint64(0x597f299cfc657e2a),
            uint64(0x5fcb6fab3ad6faec),
            uint64(0x6c44198c4a475817)
        ];
    }
}
