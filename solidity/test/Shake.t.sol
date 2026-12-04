// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity ^0.8.24;

import {Test} from "./utils/Test.sol";
import {KeccakF1600} from "./generated/KeccakF1600.sol";

/// What a FIPS 205 SHAKE verifier would cost: SHAKE256 shares Keccak-f[1600]
/// with keccak256 but pads with 0x1f instead of 0x01 and squeezes any length,
/// so the opcode cannot compute it and the permutation must run in Yul. This
/// checks a Yul Keccak-f[1600] against the opcode (one-block Keccak-256) and
/// records its gas per permutation.
contract ShakeTest is Test {
    uint256 internal constant RATE_BYTES = 136;

    function absorbOneBlock(bytes memory message, uint8 domain) internal pure returns (uint256[25] memory lanes) {
        require(message.length < RATE_BYTES);
        bytes memory block_ = new bytes(RATE_BYTES);
        for (uint256 i = 0; i < message.length; i++) {
            block_[i] = message[i];
        }
        block_[message.length] = bytes1(domain);
        block_[RATE_BYTES - 1] |= 0x80;
        for (uint256 i = 0; i < RATE_BYTES / 8; i++) {
            uint256 laneValue = 0;
            for (uint256 j = 0; j < 8; j++) {
                laneValue |= uint256(uint8(block_[8 * i + j])) << (8 * j);
            }
            lanes[i] = laneValue;
        }
    }

    function squeeze32(uint256[25] memory lanes) internal pure returns (bytes32 out) {
        bytes memory bytes_ = new bytes(32);
        for (uint256 i = 0; i < 4; i++) {
            for (uint256 j = 0; j < 8; j++) {
                bytes_[8 * i + j] = bytes1(uint8(lanes[i] >> (8 * j)));
            }
        }
        out = bytes32(bytes_);
    }

    function testFuzz_permutationMatchesKeccak256(bytes memory message) public pure {
        vm.assume(message.length < RATE_BYTES);
        uint256[25] memory lanes = absorbOneBlock(message, 0x01);
        KeccakF1600.permute(lanes);
        assertTrue(squeeze32(lanes) == keccak256(message), "keccak-f");
    }

    /// SHAKE256("") first 32 bytes (FIPS 202 test value).
    function test_shake256Empty() public pure {
        uint256[25] memory lanes = absorbOneBlock("", 0x1f);
        KeccakF1600.permute(lanes);
        assertTrue(squeeze32(lanes) == 0x46b9dd2b0ba88d13233b3feb743eeb243fcd52ea62b81b82b50c27646ed5762f, "shake256");
    }

    function test_permutationGas() public {
        uint256[25] memory lanes = absorbOneBlock("gas", 0x1f);
        uint256 start = gasleft();
        KeccakF1600.permute(lanes);
        uint256 used = start - gasleft();
        vm.snapshotValue("shake", "keccak_f1600_yul", used);
        emit log_named_uint("keccak_f1600_yul", used);
    }
}
