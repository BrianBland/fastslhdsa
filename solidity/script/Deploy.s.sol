// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity ^0.8.24;

import {Vm} from "../test/utils/Test.sol";
import {SLHDSAVerifier} from "../src/SLHDSAVerifier.sol";

/// Deploys the SLH-DSA-SHA2-128s verifier and checks one signature from the
/// fixtures against it:
///   anvil &
///   forge script script/Deploy.s.sol --rpc-url http://127.0.0.1:8545 --broadcast \
///     --private-key <anvil key>
contract Deploy {
    Vm internal constant vm = Vm(address(uint160(uint256(keccak256("hevm cheat code")))));
    string internal constant FIXTURE = "test/fixtures/SHA2-128s.json";

    function run() external returns (SLHDSAVerifier verifier) {
        vm.startBroadcast();
        verifier = new SLHDSAVerifier();
        vm.stopBroadcast();
        string memory json = vm.readFile(FIXTURE);
        bytes memory pk = vm.parseJsonBytes(json, ".cases[3].pk");
        bytes memory message = vm.parseJsonBytes(json, ".cases[3].message");
        bytes memory context = vm.parseJsonBytes(json, ".cases[3].context");
        bytes memory signature = vm.parseJsonBytes(json, ".cases[3].signature");
        require(verifier.verify(pk, message, context, signature), "signature rejected");
        message[0] = message[0] ^ 0x01;
        require(!verifier.verify(pk, message, context, signature), "changed message accepted");
    }
}
