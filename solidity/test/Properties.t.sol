// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity ^0.8.24;

import {Fixtures, Case} from "./utils/Test.sol";
import {IHarness} from "./utils/Harness.sol";
import {Sets} from "./utils/Sets.sol";
import {PreHash} from "../src/PreHash.sol";

/// Fuzzed tampering, length rules and differential checks of the optimised
/// verifier against the reference.
contract PropertiesTest is Fixtures {
    IHarness internal optimised;
    IHarness internal reference_;
    IHarness internal optimisedWide;
    /// Case 0: empty message and context; 1: 1-byte message, 255-byte
    /// context; 3: 200-byte message, 32-byte context (script/fixtures.py).
    Case internal empty;
    Case internal longContext;
    Case internal typical;
    Case internal wide;

    function setUp() public {
        optimised = Sets.optimised(0);
        reference_ = Sets.referenceHarness(0);
        optimisedWide = Sets.optimised(4);
        string memory json = vm.readFile(fixturePath("SHA2-128s"));
        empty = loadCase(json, 0);
        longContext = loadCase(json, 1);
        typical = loadCase(json, 3);
        wide = loadCase(vm.readFile(fixturePath("SHA2-256s")), 1);
    }

    function verify(IHarness harness, Case memory c) internal view returns (bool) {
        return harness.verify(c.pk, c.message, c.context, c.signature);
    }

    // ------------------------------------------------------------ fixed cases

    function test_acceptsValid() public view {
        assertTrue(verify(optimised, typical), "typical");
        assertTrue(verify(reference_, typical), "typical reference");
    }

    function test_emptyMessageAndContext() public view {
        assertEq(empty.message.length, 0, "fixture message");
        assertEq(empty.context.length, 0, "fixture context");
        assertTrue(verify(optimised, empty), "empty");
        assertTrue(verify(reference_, empty), "empty reference");
    }

    function test_context255Accepted() public view {
        assertEq(longContext.context.length, 255, "fixture context");
        assertTrue(verify(optimised, longContext), "context 255");
        assertTrue(verify(reference_, longContext), "context 255 reference");
    }

    function test_context256Rejected() public view {
        bytes memory context = new bytes(256);
        assertFalse(optimised.verify(typical.pk, typical.message, context, typical.signature), "verify");
        assertFalse(reference_.verify(typical.pk, typical.message, context, typical.signature), "reference");
        assertFalse(optimised.verifyPrehashSha256(typical.pk, typical.message, context, typical.signature), "sha256");
        bytes memory digest = new bytes(32);
        assertFalse(optimised.verifyPrehashed(typical.pk, PreHash.SHA2_256, digest, context, typical.signature), "ph");
    }

    function test_wrongSignatureLengths() public view {
        uint256 length = typical.signature.length;
        uint256[4] memory lengths = [uint256(0), length - 1, length + 1, length + 32];
        for (uint256 i = 0; i < lengths.length; i++) {
            bytes memory signature = new bytes(lengths[i]);
            for (uint256 j = 0; j < lengths[i] && j < length; j++) {
                signature[j] = typical.signature[j];
            }
            assertFalse(optimised.verify(typical.pk, typical.message, typical.context, signature), "signature length");
            assertFalse(reference_.verify(typical.pk, typical.message, typical.context, signature), "reference");
        }
    }

    function test_wrongPublicKeyLengths() public view {
        uint256[4] memory lengths = [uint256(0), 31, 33, 64];
        for (uint256 i = 0; i < lengths.length; i++) {
            bytes memory pk = new bytes(lengths[i]);
            for (uint256 j = 0; j < lengths[i] && j < typical.pk.length; j++) {
                pk[j] = typical.pk[j];
            }
            assertFalse(optimised.verify(pk, typical.message, typical.context, typical.signature), "key length");
            assertFalse(reference_.verify(pk, typical.message, typical.context, typical.signature), "reference");
        }
    }

    function test_prehashedRejectsBadFunctionOrDigestLength() public view {
        bytes memory digest = abi.encodePacked(sha256(typical.message));
        uint8[4] memory unknown = [0, 13, 200, 255];
        for (uint256 i = 0; i < unknown.length; i++) {
            assertFalse(
                optimised.verifyPrehashed(typical.pk, unknown[i], digest, typical.context, typical.signature), "id"
            );
        }
        bytes memory short = new bytes(31);
        assertFalse(
            optimised.verifyPrehashed(typical.pk, PreHash.SHA2_256, short, typical.context, typical.signature), "31"
        );
        bytes memory long = new bytes(33);
        assertFalse(
            optimised.verifyPrehashed(typical.pk, PreHash.SHA2_256, long, typical.context, typical.signature), "33"
        );
    }

    function test_pureSignatureIsNotPrehashSignature() public view {
        assertFalse(
            optimised.verifyPrehashSha256(typical.pk, typical.message, typical.context, typical.signature), "domain"
        );
    }

    /// At any gas limit a call either runs out of gas or returns the right
    /// answer: a precompile call that fails for lack of gas never turns into a
    /// result (see the SLHDSACore notes).
    function test_gasLimitSweep() public view {
        Case memory tampered = typical;
        tampered.signature = flipBit(typical.signature, 12345);
        uint256 needed = gasOfCall(typical);
        for (uint256 limit = needed - 40_000; limit < needed + 2_000; limit += 211) {
            sweepOne(typical, limit, true);
            sweepOne(tampered, limit, false);
        }
        for (uint256 limit = needed - 600; limit < needed + 600; limit += 3) {
            sweepOne(typical, limit, true);
        }
    }

    function gasOfCall(Case memory c) internal view returns (uint256) {
        uint256 start = gasleft();
        assertTrue(optimised.verify(c.pk, c.message, c.context, c.signature), "valid");
        return start - gasleft();
    }

    function sweepOne(Case memory c, uint256 limit, bool expected) internal view {
        try optimised.verify{gas: limit}(c.pk, c.message, c.context, c.signature) returns (bool valid) {
            assertTrue(valid == expected, "wrong result at a gas limit");
        } catch {}
    }

    // ------------------------------------------------------------ fuzzing

    function testFuzz_signatureBitFlip(uint256 bit) public view {
        Case memory c = typical;
        c.signature = flipBit(c.signature, bit % (c.signature.length * 8));
        assertFalse(verify(optimised, c), "changed signature accepted");
    }

    function testFuzz_messageBitFlip(uint256 bit) public view {
        Case memory c = typical;
        c.message = flipBit(c.message, bit % (c.message.length * 8));
        assertFalse(verify(optimised, c), "changed message accepted");
    }

    function testFuzz_contextBitFlip(uint256 bit) public view {
        Case memory c = longContext;
        c.context = flipBit(c.context, bit % (c.context.length * 8));
        assertFalse(verify(optimised, c), "changed context accepted");
    }

    function testFuzz_publicKeyBitFlip(uint256 bit) public view {
        Case memory c = typical;
        c.pk = flipBit(c.pk, bit % (c.pk.length * 8));
        assertFalse(verify(optimised, c), "changed key accepted");
    }

    function testFuzz_messageExtended(bytes memory suffix) public view {
        vm.assume(suffix.length > 0);
        Case memory c = typical;
        c.message = bytes.concat(c.message, suffix);
        assertFalse(verify(optimised, c), "extended message accepted");
    }

    /// forge-config: default.fuzz.runs = 16
    function testFuzz_wideSignatureBitFlip(uint256 bit) public view {
        Case memory c = wide;
        c.signature = flipBit(c.signature, bit % (c.signature.length * 8));
        assertFalse(verify(optimisedWide, c), "changed SHA2-256s signature accepted");
    }

    /// The optimised and reference verifiers agree on a signature with one
    /// byte replaced and on arbitrary messages and contexts.
    /// forge-config: default.fuzz.runs = 32
    function testFuzz_differential(uint256 position, uint8 value, bytes memory message, bytes memory context)
        public
        view
    {
        vm.assume(context.length <= 255);
        Case memory c = typical;
        c.signature = bytes.concat(c.signature);
        c.signature[position % c.signature.length] = bytes1(value);
        bool expected = reference_.verify(c.pk, message, context, c.signature);
        assertTrue(optimised.verify(c.pk, message, context, c.signature) == expected, "verifiers disagree");
        c.message = message;
        c.context = context;
        assertFalse(expected, "accepted an arbitrary message");
    }
}
