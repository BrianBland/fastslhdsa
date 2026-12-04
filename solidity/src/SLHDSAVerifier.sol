// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity ^0.8.24;

import {SLHDSA_SHA2_128s} from "./SLHDSA_SHA2_128s.sol";
import {SLHDSA_SHA2_128f} from "./SLHDSA_SHA2_128f.sol";
import {SLHDSA_SHA2_192s} from "./SLHDSA_SHA2_192s.sol";
import {SLHDSA_SHA2_192f} from "./SLHDSA_SHA2_192f.sol";
import {SLHDSA_SHA2_256s} from "./SLHDSA_SHA2_256s.sol";
import {SLHDSA_SHA2_256f} from "./SLHDSA_SHA2_256f.sol";

/// ERC-7913 signature verifier: verify(key, hash, signature) returns this
/// function's selector for a valid signature and 0xffffffff otherwise.
interface IERC7913SignatureVerifier {
    function verify(bytes calldata key, bytes32 hash, bytes calldata signature) external view returns (bytes4);
}

/// The external interface every SLH-DSA verifier contract here exposes.
interface ISLHDSAVerifier is IERC7913SignatureVerifier {
    /// slh_verify (FIPS 205 algorithm 24); publicKey = PK.seed || PK.root.
    function verify(bytes calldata publicKey, bytes calldata message, bytes calldata context, bytes calldata signature)
        external
        view
        returns (bool);

    /// hash_slh_verify (algorithm 25) with SHA-256 as PH, computed on chain.
    function verifyPrehashSha256(
        bytes calldata publicKey,
        bytes calldata message,
        bytes calldata context,
        bytes calldata signature
    ) external view returns (bool);

    /// hash_slh_verify with digest = PH(M) computed by the caller (PreHash identifiers).
    function verifyPrehashed(
        bytes calldata publicKey,
        uint8 preHash,
        bytes calldata digest,
        bytes calldata context,
        bytes calldata signature
    ) external view returns (bool);
}

/// Stateless SLH-DSA-SHA2-128s verifier. The ERC-7913 entry point treats the
/// 32-byte hash as the message of slh_verify with an empty context, so an
/// ERC-1271 account that keeps an SLH-DSA key can answer isValidSignature by
/// calling it with that key.
contract SLHDSAVerifier is ISLHDSAVerifier {
    bytes4 internal constant ERC7913_INVALID = 0xffffffff;

    function verify(bytes calldata publicKey, bytes calldata message, bytes calldata context, bytes calldata signature)
        external
        view
        returns (bool)
    {
        return SLHDSA_SHA2_128s.verify(publicKey, message, context, signature);
    }

    function verifyPrehashSha256(
        bytes calldata publicKey,
        bytes calldata message,
        bytes calldata context,
        bytes calldata signature
    ) external view returns (bool) {
        return SLHDSA_SHA2_128s.verifyPrehashSha256(publicKey, message, context, signature);
    }

    function verifyPrehashed(
        bytes calldata publicKey,
        uint8 preHash,
        bytes calldata digest,
        bytes calldata context,
        bytes calldata signature
    ) external view returns (bool) {
        return SLHDSA_SHA2_128s.verifyPrehashed(publicKey, preHash, digest, context, signature);
    }

    function verify(bytes calldata key, bytes32 hash, bytes calldata signature) external view returns (bytes4) {
        if (SLHDSA_SHA2_128s.verifyMemory(key, abi.encodePacked(hash), signature[:0], signature)) {
            return IERC7913SignatureVerifier.verify.selector;
        }
        return ERC7913_INVALID;
    }
}

/// Stateless SLH-DSA-SHA2-128f verifier. The ERC-7913 entry point treats the
/// 32-byte hash as the message of slh_verify with an empty context, so an
/// ERC-1271 account that keeps an SLH-DSA key can answer isValidSignature by
/// calling it with that key.
contract SLHDSAVerifier_SHA2_128f is ISLHDSAVerifier {
    bytes4 internal constant ERC7913_INVALID = 0xffffffff;

    function verify(bytes calldata publicKey, bytes calldata message, bytes calldata context, bytes calldata signature)
        external
        view
        returns (bool)
    {
        return SLHDSA_SHA2_128f.verify(publicKey, message, context, signature);
    }

    function verifyPrehashSha256(
        bytes calldata publicKey,
        bytes calldata message,
        bytes calldata context,
        bytes calldata signature
    ) external view returns (bool) {
        return SLHDSA_SHA2_128f.verifyPrehashSha256(publicKey, message, context, signature);
    }

    function verifyPrehashed(
        bytes calldata publicKey,
        uint8 preHash,
        bytes calldata digest,
        bytes calldata context,
        bytes calldata signature
    ) external view returns (bool) {
        return SLHDSA_SHA2_128f.verifyPrehashed(publicKey, preHash, digest, context, signature);
    }

    function verify(bytes calldata key, bytes32 hash, bytes calldata signature) external view returns (bytes4) {
        if (SLHDSA_SHA2_128f.verifyMemory(key, abi.encodePacked(hash), signature[:0], signature)) {
            return IERC7913SignatureVerifier.verify.selector;
        }
        return ERC7913_INVALID;
    }
}

/// Stateless SLH-DSA-SHA2-192s verifier. The ERC-7913 entry point treats the
/// 32-byte hash as the message of slh_verify with an empty context, so an
/// ERC-1271 account that keeps an SLH-DSA key can answer isValidSignature by
/// calling it with that key.
contract SLHDSAVerifier_SHA2_192s is ISLHDSAVerifier {
    bytes4 internal constant ERC7913_INVALID = 0xffffffff;

    function verify(bytes calldata publicKey, bytes calldata message, bytes calldata context, bytes calldata signature)
        external
        view
        returns (bool)
    {
        return SLHDSA_SHA2_192s.verify(publicKey, message, context, signature);
    }

    function verifyPrehashSha256(
        bytes calldata publicKey,
        bytes calldata message,
        bytes calldata context,
        bytes calldata signature
    ) external view returns (bool) {
        return SLHDSA_SHA2_192s.verifyPrehashSha256(publicKey, message, context, signature);
    }

    function verifyPrehashed(
        bytes calldata publicKey,
        uint8 preHash,
        bytes calldata digest,
        bytes calldata context,
        bytes calldata signature
    ) external view returns (bool) {
        return SLHDSA_SHA2_192s.verifyPrehashed(publicKey, preHash, digest, context, signature);
    }

    function verify(bytes calldata key, bytes32 hash, bytes calldata signature) external view returns (bytes4) {
        if (SLHDSA_SHA2_192s.verifyMemory(key, abi.encodePacked(hash), signature[:0], signature)) {
            return IERC7913SignatureVerifier.verify.selector;
        }
        return ERC7913_INVALID;
    }
}

/// Stateless SLH-DSA-SHA2-192f verifier. The ERC-7913 entry point treats the
/// 32-byte hash as the message of slh_verify with an empty context, so an
/// ERC-1271 account that keeps an SLH-DSA key can answer isValidSignature by
/// calling it with that key.
contract SLHDSAVerifier_SHA2_192f is ISLHDSAVerifier {
    bytes4 internal constant ERC7913_INVALID = 0xffffffff;

    function verify(bytes calldata publicKey, bytes calldata message, bytes calldata context, bytes calldata signature)
        external
        view
        returns (bool)
    {
        return SLHDSA_SHA2_192f.verify(publicKey, message, context, signature);
    }

    function verifyPrehashSha256(
        bytes calldata publicKey,
        bytes calldata message,
        bytes calldata context,
        bytes calldata signature
    ) external view returns (bool) {
        return SLHDSA_SHA2_192f.verifyPrehashSha256(publicKey, message, context, signature);
    }

    function verifyPrehashed(
        bytes calldata publicKey,
        uint8 preHash,
        bytes calldata digest,
        bytes calldata context,
        bytes calldata signature
    ) external view returns (bool) {
        return SLHDSA_SHA2_192f.verifyPrehashed(publicKey, preHash, digest, context, signature);
    }

    function verify(bytes calldata key, bytes32 hash, bytes calldata signature) external view returns (bytes4) {
        if (SLHDSA_SHA2_192f.verifyMemory(key, abi.encodePacked(hash), signature[:0], signature)) {
            return IERC7913SignatureVerifier.verify.selector;
        }
        return ERC7913_INVALID;
    }
}

/// Stateless SLH-DSA-SHA2-256s verifier. The ERC-7913 entry point treats the
/// 32-byte hash as the message of slh_verify with an empty context, so an
/// ERC-1271 account that keeps an SLH-DSA key can answer isValidSignature by
/// calling it with that key.
contract SLHDSAVerifier_SHA2_256s is ISLHDSAVerifier {
    bytes4 internal constant ERC7913_INVALID = 0xffffffff;

    function verify(bytes calldata publicKey, bytes calldata message, bytes calldata context, bytes calldata signature)
        external
        view
        returns (bool)
    {
        return SLHDSA_SHA2_256s.verify(publicKey, message, context, signature);
    }

    function verifyPrehashSha256(
        bytes calldata publicKey,
        bytes calldata message,
        bytes calldata context,
        bytes calldata signature
    ) external view returns (bool) {
        return SLHDSA_SHA2_256s.verifyPrehashSha256(publicKey, message, context, signature);
    }

    function verifyPrehashed(
        bytes calldata publicKey,
        uint8 preHash,
        bytes calldata digest,
        bytes calldata context,
        bytes calldata signature
    ) external view returns (bool) {
        return SLHDSA_SHA2_256s.verifyPrehashed(publicKey, preHash, digest, context, signature);
    }

    function verify(bytes calldata key, bytes32 hash, bytes calldata signature) external view returns (bytes4) {
        if (SLHDSA_SHA2_256s.verifyMemory(key, abi.encodePacked(hash), signature[:0], signature)) {
            return IERC7913SignatureVerifier.verify.selector;
        }
        return ERC7913_INVALID;
    }
}

/// Stateless SLH-DSA-SHA2-256f verifier. The ERC-7913 entry point treats the
/// 32-byte hash as the message of slh_verify with an empty context, so an
/// ERC-1271 account that keeps an SLH-DSA key can answer isValidSignature by
/// calling it with that key.
contract SLHDSAVerifier_SHA2_256f is ISLHDSAVerifier {
    bytes4 internal constant ERC7913_INVALID = 0xffffffff;

    function verify(bytes calldata publicKey, bytes calldata message, bytes calldata context, bytes calldata signature)
        external
        view
        returns (bool)
    {
        return SLHDSA_SHA2_256f.verify(publicKey, message, context, signature);
    }

    function verifyPrehashSha256(
        bytes calldata publicKey,
        bytes calldata message,
        bytes calldata context,
        bytes calldata signature
    ) external view returns (bool) {
        return SLHDSA_SHA2_256f.verifyPrehashSha256(publicKey, message, context, signature);
    }

    function verifyPrehashed(
        bytes calldata publicKey,
        uint8 preHash,
        bytes calldata digest,
        bytes calldata context,
        bytes calldata signature
    ) external view returns (bool) {
        return SLHDSA_SHA2_256f.verifyPrehashed(publicKey, preHash, digest, context, signature);
    }

    function verify(bytes calldata key, bytes32 hash, bytes calldata signature) external view returns (bytes4) {
        if (SLHDSA_SHA2_256f.verifyMemory(key, abi.encodePacked(hash), signature[:0], signature)) {
            return IERC7913SignatureVerifier.verify.selector;
        }
        return ERC7913_INVALID;
    }
}
