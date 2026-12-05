// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity ^0.8.24;

import "./utils/Harness.sol";
import {ParameterSet} from "../src/SLHDSAReference.sol";

/// Symbolic tests (halmos, solidity/symbolic): for every content of the public
/// key, message, context, signature and digest, and every pre-hash
/// identifier, at the lengths halmos is given, the optimised and the
/// reference verifiers return false on malformed input and never revert.
/// The paths end before any hashing, so halmos explores them exhaustively.
/// forge does not run check_ functions.
contract SymbolicLengthsTest {
    IHarness internal optimised;
    IHarness internal referenceVerifier;

    function setUp() public {
        optimised = new Harness_SHA2_128s();
        referenceVerifier = new ReferenceHarness(ParameterSet.SHA2_128s);
    }

    function rejects(IHarness harness, bytes memory pk, bytes memory message, bytes memory context, bytes memory sig)
        internal
        view
    {
        try harness.verify(pk, message, context, sig) returns (bool accepted) {
            assert(!accepted);
        } catch {
            assert(false);
        }
    }

    /// Public key or signature of a wrong length: false, no revert.
    function check_wrongLengths(bytes memory pk, bytes memory message, bytes memory context, bytes memory sig)
        public
        view
    {
        if (pk.length == 32 && sig.length == 7856) return;
        rejects(optimised, pk, message, context, sig);
        rejects(referenceVerifier, pk, message, context, sig);
    }

    /// Valid lengths but a context over 255 bytes: false, no revert.
    function check_longContext(bytes memory pk, bytes memory message, bytes memory context, bytes memory sig)
        public
        view
    {
        if (pk.length != 32 || sig.length != 7856 || context.length <= 255) return;
        rejects(optimised, pk, message, context, sig);
        rejects(referenceVerifier, pk, message, context, sig);
    }

    /// Pre-hash: an unknown function identifier or a digest of the wrong
    /// length: false, no revert.
    function check_prehashMalformed(
        bytes memory pk,
        uint8 preHash,
        bytes memory digest,
        bytes memory context,
        bytes memory sig
    ) public view {
        if (pk.length != 32 || sig.length != 7856 || context.length > 255) return;
        uint256 expected = digestBytes(preHash);
        if (expected != 0 && digest.length == expected) return;
        try optimised.verifyPrehashed(pk, preHash, digest, context, sig) returns (bool accepted) {
            assert(!accepted);
        } catch {
            assert(false);
        }
        try referenceVerifier.verifyPrehashed(pk, preHash, digest, context, sig) returns (bool accepted) {
            assert(!accepted);
        } catch {
            assert(false);
        }
    }

    /// Internal interface with a wrong public key or signature length.
    function check_internalWrongLengths(bytes memory pk, bytes memory mPrime, bytes memory sig) public view {
        if (pk.length == 32 && sig.length == 7856) return;
        try optimised.verifyInternal(pk, mPrime, sig) returns (bool accepted) {
            assert(!accepted);
        } catch {
            assert(false);
        }
    }

    function digestBytes(uint8 preHash) internal pure returns (uint256) {
        if (preHash == 1 || preHash == 6 || preHash == 8 || preHash == 11) return 32;
        if (preHash == 2 || preHash == 9) return 48;
        if (preHash == 3 || preHash == 10 || preHash == 12) return 64;
        if (preHash == 4 || preHash == 5 || preHash == 7) return 28;
        return 0;
    }
}
