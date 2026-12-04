// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity ^0.8.24;

import {Fixtures, Case} from "./utils/Test.sol";
import {IHarness} from "./utils/Harness.sol";
import {Sets} from "./utils/Sets.sol";
import {SLHDSACoreProfiled} from "./generated/SLHDSACoreProfiled.sol";

/// SLHDSACore with gas marks at the phase boundaries (script/test_libraries.py).
contract ProfiledHarness {
    function verify(
        uint256 params,
        bytes calldata pk,
        bytes calldata message,
        bytes calldata context,
        bytes calldata sig
    ) external view returns (bool valid, uint256[32] memory marks) {
        valid = SLHDSACoreProfiled.verify(params, pk, message, context, sig);
        // The profile is the last 32 words of the core's scratch, which ends at
        // the free memory pointer when verify returns.
        assembly ("memory-safe") {
            mcopy(marks, sub(mload(0x40), 1024), 1024)
        }
    }
}

/// Gas of verify on the library's own signatures: per set the median, minimum
/// and maximum over the fixtures, a phase breakdown, the reference verifier,
/// and the calldata cost of a call carrying the signature. Values are written
/// to snapshots/ (forge's gas snapshot files) and logged with -vv.
contract GasTest is Fixtures {
    /// EIP-2028 calldata gas per byte, and the EIP-7623 floor per token.
    uint256 internal constant ZERO_BYTE_GAS = 4;
    uint256 internal constant NONZERO_BYTE_GAS = 16;
    uint256 internal constant FLOOR_GAS_PER_TOKEN = 10;
    uint256 internal constant TOKENS_PER_NONZERO_BYTE = 4;
    uint256 internal constant TRANSACTION_GAS = 21000;
    uint256 internal constant PROFILE_SETUP = 0;
    uint256 internal constant PROFILE_END = 31;

    function measure(uint256 set) internal {
        string memory name = Sets.name(set);
        string memory json = vm.readFile(fixturePath(name));
        IHarness optimised = Sets.optimised(set);
        uint256 count = caseCount(json);
        uint256[] memory gas = new uint256[](count);
        uint256 pure_ = 0;
        for (uint256 i = 0; i < count; i++) {
            Case memory c = loadCase(json, i);
            if (c.prehash) continue;
            (bool valid, uint256 used) = optimised.verifyGas(c.pk, c.message, c.context, c.signature);
            assertTrue(valid, "fixture rejected");
            gas[pure_++] = used;
        }
        sort(gas, pure_);
        string memory group = string.concat("verify_", name);
        record(group, "optimised_median", median(gas, pure_));
        record(group, "optimised_min", gas[0]);
        record(group, "optimised_max", gas[pure_ - 1]);
        record(group, "samples", pure_);
        Case memory first = loadCase(json, 0);
        record(group, "calldata_eip2028", calldataGas(first));
        record(group, "calldata_eip7623_floor", calldataFloor(first));
        breakdown(set, group, first);
    }

    function breakdown(uint256 set, string memory group, Case memory c) internal {
        ProfiledHarness harness = new ProfiledHarness();
        (bool valid, uint256[32] memory marks) =
            harness.verify(Sets.params(set), c.pk, c.message, c.context, c.signature);
        assertTrue(valid, "profiled rejected");
        uint256 layers = (Sets.params(set) >> 16) & 0xff;
        record(group, "phase_setup", marks[0] - marks[1]);
        record(group, "phase_h_msg", marks[1] - marks[2]);
        record(group, "phase_fors", marks[2] - marks[3]);
        uint256 hypertree = 0;
        for (uint256 layer = 0; layer < layers; layer++) {
            uint256 used = marks[3 + layer] - marks[4 + layer];
            hypertree += used;
            record(group, string.concat("phase_layer_", vm.toString(layer)), used);
        }
        record(group, "phase_hypertree", hypertree);
        record(group, "phase_compare", marks[3 + layers] - marks[PROFILE_END]);
    }

    function measureReference(uint256 set, uint256 caseIndex) internal {
        string memory name = Sets.name(set);
        Case memory c = loadCase(vm.readFile(fixturePath(name)), caseIndex);
        (bool valid, uint256 used) = Sets.referenceHarness(set).verifyGas(c.pk, c.message, c.context, c.signature);
        assertTrue(valid, "reference rejected");
        record(string.concat("verify_", name), "reference", used);
    }

    function record(string memory group, string memory key, uint256 value) internal {
        vm.snapshotValue(group, key, value);
        emit log_named_uint(string.concat(group, ".", key), value);
    }

    function calldataGas(Case memory c) internal pure returns (uint256 gas) {
        bytes memory data = callData(c);
        for (uint256 i = 0; i < data.length; i++) {
            gas += data[i] == 0 ? ZERO_BYTE_GAS : NONZERO_BYTE_GAS;
        }
    }

    function calldataFloor(Case memory c) internal pure returns (uint256 tokens) {
        bytes memory data = callData(c);
        for (uint256 i = 0; i < data.length; i++) {
            tokens += data[i] == 0 ? 1 : TOKENS_PER_NONZERO_BYTE;
        }
        return TRANSACTION_GAS + FLOOR_GAS_PER_TOKEN * tokens;
    }

    function callData(Case memory c) internal pure returns (bytes memory) {
        return abi.encodeCall(IHarness.verify, (c.pk, c.message, c.context, c.signature));
    }

    function sort(uint256[] memory values, uint256 count) internal pure {
        for (uint256 i = 1; i < count; i++) {
            uint256 value = values[i];
            uint256 j = i;
            while (j > 0 && values[j - 1] > value) {
                values[j] = values[j - 1];
                j--;
            }
            values[j] = value;
        }
    }

    function median(uint256[] memory sorted, uint256 count) internal pure returns (uint256) {
        if (count % 2 == 1) return sorted[count / 2];
        return (sorted[count / 2 - 1] + sorted[count / 2]) / 2;
    }

    function test_gas_SHA2_128s() public {
        measure(0);
        measureReference(0, 0);
    }

    function test_gas_SHA2_128f() public {
        measure(1);
        measureReference(1, 0);
    }

    function test_gas_SHA2_192s() public {
        measure(2);
        measureReference(2, 0);
    }

    function test_gas_SHA2_192f() public {
        measure(3);
    }

    function test_gas_SHA2_256s() public {
        measure(4);
    }

    function test_gas_SHA2_256f() public {
        measure(5);
    }

    /// Median and maximum over many fresh signatures from the library through
    /// FFI: SLHDSA_GAS_SAMPLES=N forge test --ffi --mt test_gasDistribution -vv
    function test_gasDistribution() public {
        uint256 samples = vm.envOr("SLHDSA_GAS_SAMPLES", uint256(0));
        if (samples == 0) return;
        uint256 set = vm.envOr("SLHDSA_GAS_SET", uint256(0));
        IHarness optimised = Sets.optimised(set);
        uint256[] memory gas = new uint256[](samples);
        for (uint256 i = 0; i < samples; i++) {
            string[] memory command = new string[](5);
            command[0] = "python3";
            command[1] = "script/fixtures.py";
            command[2] = "sign";
            command[3] = Sets.name(set);
            command[4] = vm.toString(i);
            (bytes memory pk, bytes memory message, bytes memory context, bytes memory sig) =
                abi.decode(vm.ffi(command), (bytes, bytes, bytes, bytes));
            (bool valid, uint256 used) = optimised.verifyGas(pk, message, context, sig);
            assertTrue(valid, "fresh signature rejected");
            gas[i] = used;
        }
        sort(gas, samples);
        string memory group = string.concat("distribution_", Sets.name(set));
        emit log_named_uint(string.concat(group, ".samples"), samples);
        emit log_named_uint(string.concat(group, ".min"), gas[0]);
        emit log_named_uint(string.concat(group, ".median"), median(gas, samples));
        emit log_named_uint(string.concat(group, ".max"), gas[samples - 1]);
    }
}
