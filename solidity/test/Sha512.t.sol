// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity ^0.8.24;

import {Test} from "./utils/Test.sol";
import {Sha512Reference} from "../src/Sha512Reference.sol";
import {Sha512Yul} from "./generated/Sha512Yul.sol";

/// The core's Yul SHA-512 against FIPS 180-4 answers and the reference.
contract Sha512Test is Test {
    function test_sha512KnownAnswers() public pure {
        bytes memory abc = Sha512Yul.hash("abc");
        assertEq(
            abc,
            hex"ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f",
            "abc"
        );
        assertEq(
            Sha512Yul.hash(""),
            hex"cf83e1357eefb8bdf1542850d66d8007d620e4050b5715dc83f4a921d36ce9ce47d0d13c5d85f2b0ff8318d2877eec2f63b931bd47417a81a538327af927da3e",
            "empty"
        );
        bytes memory twoBlocks =
            "abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmnhijklmnoijklmnopjklmnopqklmnopqrlmnopqrsmnopqrstnopqrstu";
        assertEq(
            Sha512Yul.hash(twoBlocks),
            hex"8e959b75dae313da8cf4f72814fc143f8f7779c6eb9f7fa17299aeadb6889018501d289e4900f7e4331b99dec4b5433ac7d329eeb6dd26545e96e55b874be909",
            "two blocks"
        );
        assertEq(Sha512Reference.hash(twoBlocks), Sha512Yul.hash(twoBlocks), "reference two blocks");
    }

    function testFuzz_sha512MatchesReference(bytes memory data) public pure {
        vm.assume(data.length < 700);
        assertEq(Sha512Yul.hash(data), Sha512Reference.hash(data), "sha512");
    }

    function test_sha512BlockBoundaries() public pure {
        uint256[10] memory lengths = [uint256(0), 1, 111, 112, 127, 128, 129, 239, 240, 256];
        for (uint256 i = 0; i < lengths.length; i++) {
            bytes memory data = new bytes(lengths[i]);
            for (uint256 j = 0; j < data.length; j++) {
                data[j] = bytes1(uint8(j * 7 + i));
            }
            assertEq(Sha512Yul.hash(data), Sha512Reference.hash(data), "boundary");
        }
    }
}
