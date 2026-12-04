// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity ^0.8.24;

import {ParameterSet, SLHDSAReference} from "../../src/SLHDSAReference.sol";
import {SLHDSA_SHA2_128s} from "../../src/SLHDSA_SHA2_128s.sol";
import {SLHDSA_SHA2_128f} from "../../src/SLHDSA_SHA2_128f.sol";
import {SLHDSA_SHA2_192s} from "../../src/SLHDSA_SHA2_192s.sol";
import {SLHDSA_SHA2_192f} from "../../src/SLHDSA_SHA2_192f.sol";
import {SLHDSA_SHA2_256s} from "../../src/SLHDSA_SHA2_256s.sol";
import {SLHDSA_SHA2_256f} from "../../src/SLHDSA_SHA2_256f.sol";

/// One verifier behind external functions, so tests reach the libraries with
/// calldata arguments and measure the gas of the verification alone.
interface IHarness {
    function verify(bytes calldata pk, bytes calldata message, bytes calldata context, bytes calldata signature)
        external
        view
        returns (bool);

    function verifyPrehashed(
        bytes calldata pk,
        uint8 preHash,
        bytes calldata digest,
        bytes calldata context,
        bytes calldata signature
    ) external view returns (bool);

    function verifyInternal(bytes calldata pk, bytes calldata mPrime, bytes calldata signature)
        external
        view
        returns (bool);

    function verifyPrehashSha256(
        bytes calldata pk,
        bytes calldata message,
        bytes calldata context,
        bytes calldata signature
    ) external view returns (bool);

    /// Gas of verify measured inside the call: no calldata, ABI decoding or call costs.
    function verifyGas(bytes calldata pk, bytes calldata message, bytes calldata context, bytes calldata signature)
        external
        view
        returns (bool valid, uint256 gasUsed);
}

contract ReferenceHarness is IHarness {
    ParameterSet internal immutable set;

    constructor(ParameterSet set_) {
        set = set_;
    }

    function verify(bytes calldata pk, bytes calldata message, bytes calldata context, bytes calldata signature)
        external
        view
        returns (bool)
    {
        return SLHDSAReference.verify(set, pk, message, context, signature);
    }

    function verifyPrehashed(
        bytes calldata pk,
        uint8 preHash,
        bytes calldata digest,
        bytes calldata context,
        bytes calldata signature
    ) external view returns (bool) {
        return SLHDSAReference.verifyPrehashed(set, pk, preHash, digest, context, signature);
    }

    function verifyInternal(bytes calldata pk, bytes calldata mPrime, bytes calldata signature)
        external
        view
        returns (bool)
    {
        return SLHDSAReference.verifyInternal(set, pk, mPrime, signature);
    }

    function verifyPrehashSha256(
        bytes calldata pk,
        bytes calldata message,
        bytes calldata context,
        bytes calldata signature
    ) external view returns (bool) {
        return SLHDSAReference.verifyPrehashed(set, pk, 1, abi.encodePacked(sha256(message)), context, signature);
    }

    function verifyGas(bytes calldata pk, bytes calldata message, bytes calldata context, bytes calldata signature)
        external
        view
        returns (bool valid, uint256 gasUsed)
    {
        uint256 start = gasleft();
        valid = SLHDSAReference.verify(set, pk, message, context, signature);
        gasUsed = start - gasleft();
    }
}

contract Harness_SHA2_128s is IHarness {
    function verify(bytes calldata pk, bytes calldata message, bytes calldata context, bytes calldata signature)
        external
        view
        returns (bool)
    {
        return SLHDSA_SHA2_128s.verify(pk, message, context, signature);
    }

    function verifyPrehashed(
        bytes calldata pk,
        uint8 preHash,
        bytes calldata digest,
        bytes calldata context,
        bytes calldata signature
    ) external view returns (bool) {
        return SLHDSA_SHA2_128s.verifyPrehashed(pk, preHash, digest, context, signature);
    }

    function verifyPrehashSha256(
        bytes calldata pk,
        bytes calldata message,
        bytes calldata context,
        bytes calldata signature
    ) external view returns (bool) {
        return SLHDSA_SHA2_128s.verifyPrehashSha256(pk, message, context, signature);
    }

    function verifyInternal(bytes calldata pk, bytes calldata mPrime, bytes calldata signature)
        external
        view
        returns (bool)
    {
        return SLHDSA_SHA2_128s.verifyInternal(pk, mPrime, signature);
    }

    function verifyGas(bytes calldata pk, bytes calldata message, bytes calldata context, bytes calldata signature)
        external
        view
        returns (bool valid, uint256 gasUsed)
    {
        uint256 start = gasleft();
        valid = SLHDSA_SHA2_128s.verify(pk, message, context, signature);
        gasUsed = start - gasleft();
    }
}

contract Harness_SHA2_128f is IHarness {
    function verify(bytes calldata pk, bytes calldata message, bytes calldata context, bytes calldata signature)
        external
        view
        returns (bool)
    {
        return SLHDSA_SHA2_128f.verify(pk, message, context, signature);
    }

    function verifyPrehashed(
        bytes calldata pk,
        uint8 preHash,
        bytes calldata digest,
        bytes calldata context,
        bytes calldata signature
    ) external view returns (bool) {
        return SLHDSA_SHA2_128f.verifyPrehashed(pk, preHash, digest, context, signature);
    }

    function verifyPrehashSha256(
        bytes calldata pk,
        bytes calldata message,
        bytes calldata context,
        bytes calldata signature
    ) external view returns (bool) {
        return SLHDSA_SHA2_128f.verifyPrehashSha256(pk, message, context, signature);
    }

    function verifyInternal(bytes calldata pk, bytes calldata mPrime, bytes calldata signature)
        external
        view
        returns (bool)
    {
        return SLHDSA_SHA2_128f.verifyInternal(pk, mPrime, signature);
    }

    function verifyGas(bytes calldata pk, bytes calldata message, bytes calldata context, bytes calldata signature)
        external
        view
        returns (bool valid, uint256 gasUsed)
    {
        uint256 start = gasleft();
        valid = SLHDSA_SHA2_128f.verify(pk, message, context, signature);
        gasUsed = start - gasleft();
    }
}

contract Harness_SHA2_192s is IHarness {
    function verify(bytes calldata pk, bytes calldata message, bytes calldata context, bytes calldata signature)
        external
        view
        returns (bool)
    {
        return SLHDSA_SHA2_192s.verify(pk, message, context, signature);
    }

    function verifyPrehashed(
        bytes calldata pk,
        uint8 preHash,
        bytes calldata digest,
        bytes calldata context,
        bytes calldata signature
    ) external view returns (bool) {
        return SLHDSA_SHA2_192s.verifyPrehashed(pk, preHash, digest, context, signature);
    }

    function verifyPrehashSha256(
        bytes calldata pk,
        bytes calldata message,
        bytes calldata context,
        bytes calldata signature
    ) external view returns (bool) {
        return SLHDSA_SHA2_192s.verifyPrehashSha256(pk, message, context, signature);
    }

    function verifyInternal(bytes calldata pk, bytes calldata mPrime, bytes calldata signature)
        external
        view
        returns (bool)
    {
        return SLHDSA_SHA2_192s.verifyInternal(pk, mPrime, signature);
    }

    function verifyGas(bytes calldata pk, bytes calldata message, bytes calldata context, bytes calldata signature)
        external
        view
        returns (bool valid, uint256 gasUsed)
    {
        uint256 start = gasleft();
        valid = SLHDSA_SHA2_192s.verify(pk, message, context, signature);
        gasUsed = start - gasleft();
    }
}

contract Harness_SHA2_192f is IHarness {
    function verify(bytes calldata pk, bytes calldata message, bytes calldata context, bytes calldata signature)
        external
        view
        returns (bool)
    {
        return SLHDSA_SHA2_192f.verify(pk, message, context, signature);
    }

    function verifyPrehashed(
        bytes calldata pk,
        uint8 preHash,
        bytes calldata digest,
        bytes calldata context,
        bytes calldata signature
    ) external view returns (bool) {
        return SLHDSA_SHA2_192f.verifyPrehashed(pk, preHash, digest, context, signature);
    }

    function verifyPrehashSha256(
        bytes calldata pk,
        bytes calldata message,
        bytes calldata context,
        bytes calldata signature
    ) external view returns (bool) {
        return SLHDSA_SHA2_192f.verifyPrehashSha256(pk, message, context, signature);
    }

    function verifyInternal(bytes calldata pk, bytes calldata mPrime, bytes calldata signature)
        external
        view
        returns (bool)
    {
        return SLHDSA_SHA2_192f.verifyInternal(pk, mPrime, signature);
    }

    function verifyGas(bytes calldata pk, bytes calldata message, bytes calldata context, bytes calldata signature)
        external
        view
        returns (bool valid, uint256 gasUsed)
    {
        uint256 start = gasleft();
        valid = SLHDSA_SHA2_192f.verify(pk, message, context, signature);
        gasUsed = start - gasleft();
    }
}

contract Harness_SHA2_256s is IHarness {
    function verify(bytes calldata pk, bytes calldata message, bytes calldata context, bytes calldata signature)
        external
        view
        returns (bool)
    {
        return SLHDSA_SHA2_256s.verify(pk, message, context, signature);
    }

    function verifyPrehashed(
        bytes calldata pk,
        uint8 preHash,
        bytes calldata digest,
        bytes calldata context,
        bytes calldata signature
    ) external view returns (bool) {
        return SLHDSA_SHA2_256s.verifyPrehashed(pk, preHash, digest, context, signature);
    }

    function verifyPrehashSha256(
        bytes calldata pk,
        bytes calldata message,
        bytes calldata context,
        bytes calldata signature
    ) external view returns (bool) {
        return SLHDSA_SHA2_256s.verifyPrehashSha256(pk, message, context, signature);
    }

    function verifyInternal(bytes calldata pk, bytes calldata mPrime, bytes calldata signature)
        external
        view
        returns (bool)
    {
        return SLHDSA_SHA2_256s.verifyInternal(pk, mPrime, signature);
    }

    function verifyGas(bytes calldata pk, bytes calldata message, bytes calldata context, bytes calldata signature)
        external
        view
        returns (bool valid, uint256 gasUsed)
    {
        uint256 start = gasleft();
        valid = SLHDSA_SHA2_256s.verify(pk, message, context, signature);
        gasUsed = start - gasleft();
    }
}

contract Harness_SHA2_256f is IHarness {
    function verify(bytes calldata pk, bytes calldata message, bytes calldata context, bytes calldata signature)
        external
        view
        returns (bool)
    {
        return SLHDSA_SHA2_256f.verify(pk, message, context, signature);
    }

    function verifyPrehashed(
        bytes calldata pk,
        uint8 preHash,
        bytes calldata digest,
        bytes calldata context,
        bytes calldata signature
    ) external view returns (bool) {
        return SLHDSA_SHA2_256f.verifyPrehashed(pk, preHash, digest, context, signature);
    }

    function verifyPrehashSha256(
        bytes calldata pk,
        bytes calldata message,
        bytes calldata context,
        bytes calldata signature
    ) external view returns (bool) {
        return SLHDSA_SHA2_256f.verifyPrehashSha256(pk, message, context, signature);
    }

    function verifyInternal(bytes calldata pk, bytes calldata mPrime, bytes calldata signature)
        external
        view
        returns (bool)
    {
        return SLHDSA_SHA2_256f.verifyInternal(pk, mPrime, signature);
    }

    function verifyGas(bytes calldata pk, bytes calldata message, bytes calldata context, bytes calldata signature)
        external
        view
        returns (bool valid, uint256 gasUsed)
    {
        uint256 start = gasleft();
        valid = SLHDSA_SHA2_256f.verify(pk, message, context, signature);
        gasUsed = start - gasleft();
    }
}
