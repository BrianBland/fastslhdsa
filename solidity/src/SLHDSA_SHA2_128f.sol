// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity ^0.8.24;

import {SLHDSACore} from "./SLHDSACore.sol";

/// @title SLHDSA_SHA2_128f
/// @notice SLH-DSA-SHA2-128f verification (FIPS 205): n = 16, h = 66, d = 22,
/// h' = 3, a = 6, k = 33, lg_w = 4, m = 34. Every function returns false
/// on malformed input (lengths, context over 255 bytes) and never reverts on it.
library SLHDSA_SHA2_128f {
    uint256 internal constant N = 16;
    uint256 internal constant PUBLIC_KEY_BYTES = 32;
    uint256 internal constant SIGNATURE_BYTES = 17088;
    uint256 internal constant CONTEXT_BYTES_MAX = 255;

    /// n | h' << 8 | d << 16 | a << 24 | k << 32 | m << 40 | signature bytes << 48.
    uint256 internal constant PARAMS = N | (3 << SLHDSACore.SHIFT_H_PRIME) | (22 << SLHDSACore.SHIFT_D)
        | (6 << SLHDSACore.SHIFT_A) | (33 << SLHDSACore.SHIFT_K) | (34 << SLHDSACore.SHIFT_M)
        | (SIGNATURE_BYTES << SLHDSACore.SHIFT_SIGNATURE_BYTES);

    /// slh_verify: publicKey = PK.seed || PK.root.
    function verify(bytes calldata publicKey, bytes calldata message, bytes calldata context, bytes calldata signature)
        internal
        view
        returns (bool)
    {
        return SLHDSACore.verify(PARAMS, publicKey, message, context, signature);
    }

    /// slh_verify with the message in memory (for messages built on chain).
    function verifyMemory(
        bytes calldata publicKey,
        bytes memory message,
        bytes calldata context,
        bytes calldata signature
    ) internal view returns (bool) {
        return SLHDSACore.verifyMemory(PARAMS, publicKey, message, context, signature);
    }

    /// hash_slh_verify with SHA-256 as PH, computed here from the message.
    function verifyPrehashSha256(
        bytes calldata publicKey,
        bytes calldata message,
        bytes calldata context,
        bytes calldata signature
    ) internal view returns (bool) {
        return SLHDSACore.verifyPrehashSha256(PARAMS, publicKey, message, context, signature);
    }

    /// hash_slh_verify with digest = PH(M) computed by the caller with preHash
    /// (an identifier of PreHash).
    function verifyPrehashed(
        bytes calldata publicKey,
        uint8 preHash,
        bytes calldata digest,
        bytes calldata context,
        bytes calldata signature
    ) internal view returns (bool) {
        return SLHDSACore.verifyPrehashed(PARAMS, publicKey, preHash, digest, context, signature);
    }

    /// slh_verify_internal on a formatted M' (for protocols that format M'
    /// themselves and for test vectors).
    function verifyInternal(bytes calldata publicKey, bytes calldata mPrime, bytes calldata signature)
        internal
        view
        returns (bool)
    {
        return SLHDSACore.verifyInternal(PARAMS, publicKey, mPrime, signature);
    }
}
