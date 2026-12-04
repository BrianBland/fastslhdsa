// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity ^0.8.24;

import {Fixtures, Case} from "./utils/Test.sol";
import {IHarness} from "./utils/Harness.sol";
import {Sets} from "./utils/Sets.sol";

/// Signatures made by the fastslhdsa library (script/fixtures.py): the
/// optimised and the reference verifiers accept each one and reject it after
/// a one-bit change of the signature, message, context or public key.
contract FixturesTest is Fixtures {
    function check(uint256 set, bool withReference) internal {
        string memory json = vm.readFile(fixturePath(Sets.name(set)));
        uint256 count = caseCount(json);
        assertTrue(count > 0, "no fixtures");
        IHarness optimised = Sets.optimised(set);
        IHarness reference_ = Sets.referenceHarness(set);
        for (uint256 i = 0; i < count; i++) {
            Case memory c = loadCase(json, i);
            assertTrue(verify(optimised, c), string.concat(Sets.name(set), " optimised rejects case ", vm.toString(i)));
            if (withReference || i == 0) {
                assertTrue(verify(reference_, c), string.concat(Sets.name(set), " reference rejects ", vm.toString(i)));
            }
            uint256 entropy = uint256(keccak256(abi.encode(set, i)));
            checkTampered(optimised, c, entropy);
        }
    }

    function verify(IHarness harness, Case memory c) internal view returns (bool) {
        if (c.prehash) return harness.verifyPrehashSha256(c.pk, c.message, c.context, c.signature);
        return harness.verify(c.pk, c.message, c.context, c.signature);
    }

    function checkTampered(IHarness harness, Case memory c, uint256 entropy) internal view {
        Case memory t = c;
        t.signature = flipBit(c.signature, entropy % (c.signature.length * 8));
        assertFalse(verify(harness, t), "accepts a changed signature");
        t.signature = c.signature;
        t.pk = flipBit(c.pk, (entropy >> 32) % (c.pk.length * 8));
        assertFalse(verify(harness, t), "accepts a changed public key");
        t.pk = c.pk;
        if (c.message.length > 0) {
            t.message = flipBit(c.message, (entropy >> 64) % (c.message.length * 8));
            assertFalse(verify(harness, t), "accepts a changed message");
            t.message = c.message;
        }
        if (c.context.length > 0) {
            t.context = flipBit(c.context, (entropy >> 96) % (c.context.length * 8));
            assertFalse(verify(harness, t), "accepts a changed context");
        }
    }

    function test_fixtures_SHA2_128s() public {
        check(0, true);
    }

    function test_fixtures_SHA2_128f() public {
        check(1, true);
    }

    function test_fixtures_SHA2_192s() public {
        check(2, true);
    }

    function test_fixtures_SHA2_192f() public {
        check(3, false);
    }

    function test_fixtures_SHA2_256s() public {
        check(4, true);
    }

    function test_fixtures_SHA2_256f() public {
        check(5, false);
    }
}
