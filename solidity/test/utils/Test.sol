// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity ^0.8.24;

/// The Foundry cheatcodes the tests use (a subset of forge-std's Vm), so the
/// project has no dependencies to install.
interface Vm {
    function readFile(string calldata path) external view returns (string memory);
    function parseJsonString(string calldata json, string calldata key) external pure returns (string memory);
    function parseJsonUint(string calldata json, string calldata key) external pure returns (uint256);
    function parseJsonBool(string calldata json, string calldata key) external pure returns (bool);
    function keyExistsJson(string calldata json, string calldata key) external view returns (bool);
    function parseBytes(string calldata value) external pure returns (bytes memory);
    function toString(uint256 value) external pure returns (string memory);
    function toString(bytes calldata value) external pure returns (string memory);
    function assume(bool condition) external pure;
    function pauseGasMetering() external;
    function resumeGasMetering() external;
    function snapshotValue(string calldata group, string calldata name, uint256 value) external;
    function envOr(string calldata name, uint256 defaultValue) external view returns (uint256);
    function expectRevert(bytes4 selector) external;
    function startBroadcast() external;
    function stopBroadcast() external;
    function parseJsonBytes(string calldata json, string calldata key) external pure returns (bytes memory);
    function ffi(string[] calldata command) external returns (bytes memory);
    function envOr(string calldata name, bool defaultValue) external view returns (bool);
}

/// Minimal assertions on top of the cheatcodes.
abstract contract Test {
    event log_named_uint(string key, uint256 val);
    event log_named_string(string key, string val);

    Vm internal constant vm = Vm(address(uint160(uint256(keccak256("hevm cheat code")))));

    function assertTrue(bool condition, string memory message) internal pure {
        if (!condition) revert(message);
    }

    function assertFalse(bool condition, string memory message) internal pure {
        if (condition) revert(message);
    }

    function assertEq(uint256 a, uint256 b, string memory message) internal pure {
        if (a != b) revert(message);
    }

    function assertEq(bytes memory a, bytes memory b, string memory message) internal pure {
        if (keccak256(a) != keccak256(b)) revert(message);
    }

    function hexBytes(string memory value) internal pure returns (bytes memory) {
        return vm.parseBytes(string.concat("0x", value));
    }

    function flipBit(bytes memory data, uint256 bit) internal pure returns (bytes memory out) {
        out = bytes.concat(data);
        out[bit / 8] = out[bit / 8] ^ bytes1(uint8(1 << (bit % 8)));
    }
}

/// A valid signature from the fastslhdsa library (test/fixtures, script/fixtures.py).
struct Case {
    bytes pk;
    bytes message;
    bytes context;
    bytes signature;
    bool prehash;
}

abstract contract Fixtures is Test {
    function fixturePath(string memory set) internal pure returns (string memory) {
        return string.concat("test/fixtures/", set, ".json");
    }

    function caseCount(string memory json) internal view returns (uint256 count) {
        while (vm.keyExistsJson(json, string.concat(".cases[", vm.toString(count), "]"))) count++;
    }

    function loadCase(string memory json, uint256 i) internal pure returns (Case memory c) {
        string memory key = string.concat(".cases[", vm.toString(i), "]");
        c.pk = vm.parseJsonBytes(json, string.concat(key, ".pk"));
        c.message = vm.parseJsonBytes(json, string.concat(key, ".message"));
        c.context = vm.parseJsonBytes(json, string.concat(key, ".context"));
        c.signature = vm.parseJsonBytes(json, string.concat(key, ".signature"));
        c.prehash = vm.parseJsonUint(json, string.concat(key, ".prehash")) == 1;
    }
}
