// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity ^0.8.24;

import {Fixtures, Case} from "./utils/Test.sol";
import {
    IERC7913SignatureVerifier,
    ISLHDSAVerifier,
    SLHDSAVerifier,
    SLHDSAVerifier_SHA2_128f,
    SLHDSAVerifier_SHA2_192s
} from "../src/SLHDSAVerifier.sol";
import {PreHash} from "../src/PreHash.sol";
import {Deploy} from "../script/Deploy.s.sol";

/// The deployable verifier contracts, their ERC-7913 entry point and the
/// deployment script.
contract VerifierTest is Fixtures {
    bytes4 internal constant ERC7913_INVALID = 0xffffffff;

    function check(ISLHDSAVerifier verifier, string memory set) internal view {
        string memory json = vm.readFile(fixturePath(set));
        uint256 count = caseCount(json);
        for (uint256 i = 0; i < count; i++) {
            Case memory c = loadCase(json, i);
            if (c.prehash) {
                assertTrue(verifier.verifyPrehashSha256(c.pk, c.message, c.context, c.signature), "prehash");
                bytes memory digest = abi.encodePacked(sha256(c.message));
                assertTrue(verifier.verifyPrehashed(c.pk, PreHash.SHA2_256, digest, c.context, c.signature), "digest");
                assertFalse(verifier.verify(c.pk, c.message, c.context, c.signature), "prehash as pure");
            } else {
                assertTrue(verifier.verify(c.pk, c.message, c.context, c.signature), "pure");
            }
            if (!c.prehash && c.message.length == 32 && c.context.length == 0) {
                checkErc7913(verifier, c);
            }
        }
    }

    function checkErc7913(ISLHDSAVerifier verifier, Case memory c) internal view {
        bytes32 hash = bytes32(c.message);
        bytes4 answer = IERC7913SignatureVerifier(verifier).verify(c.pk, hash, c.signature);
        assertTrue(answer == IERC7913SignatureVerifier.verify.selector, "ERC-7913 valid");
        answer = IERC7913SignatureVerifier(verifier).verify(c.pk, hash ^ bytes32(uint256(1)), c.signature);
        assertTrue(answer == ERC7913_INVALID, "ERC-7913 changed hash");
        answer = IERC7913SignatureVerifier(verifier).verify(c.pk, hash, new bytes(7));
        assertTrue(answer == ERC7913_INVALID, "ERC-7913 short signature");
    }

    function test_verifier_SHA2_128s() public {
        check(new SLHDSAVerifier(), "SHA2-128s");
    }

    function test_verifier_SHA2_128f() public {
        check(new SLHDSAVerifier_SHA2_128f(), "SHA2-128f");
    }

    function test_verifier_SHA2_192s() public {
        check(new SLHDSAVerifier_SHA2_192s(), "SHA2-192s");
    }

    function test_deployScript() public {
        SLHDSAVerifier verifier = new Deploy().run();
        assertTrue(address(verifier).code.length > 0, "not deployed");
    }
}
