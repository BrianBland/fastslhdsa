// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity ^0.8.24;

import {Test} from "./utils/Test.sol";
import "./utils/Harness.sol";
import {ParameterSet} from "../src/SLHDSAReference.sol";

/// NIST ACVP SLH-DSA sigVer vectors (../vectors/acvp/sigVer): every case of
/// every test group, pure, pre-hash and internal interfaces, including the
/// expected failures.
abstract contract AcvpRunner is Test {
    uint256 internal constant CASES_PER_SET = 42;

    struct Run {
        string json;
        string digests;
        string name;
        IHarness harness;
    }

    function runSet(string memory name, IHarness harness) internal view {
        Run memory run = Run({
            json: vm.readFile(string.concat("../vectors/acvp/sigVer/SLH-DSA-", name, ".json")),
            digests: vm.readFile("test/fixtures/acvp_prehash_digests.json"),
            name: name,
            harness: harness
        });
        uint256 cases = 0;
        for (uint256 g = 0; vm.keyExistsJson(run.json, groupKey(g)); g++) {
            for (uint256 t = 0; vm.keyExistsJson(run.json, testKey(g, t)); t++) {
                runCase(run, g, t);
                cases++;
            }
        }
        assertEq(cases, CASES_PER_SET, "case count");
    }

    function runCase(Run memory run, uint256 g, uint256 t) internal view {
        string memory key = testKey(g, t);
        bool expected = vm.parseJsonBool(run.json, string.concat(key, ".testPassed"));
        uint256 tcId = vm.parseJsonUint(run.json, string.concat(key, ".tcId"));
        bool actual = verifyCase(run, groupKey(g), key, tcId);
        assertTrue(actual == expected, string.concat(run.name, " tcId ", vm.toString(tcId)));
    }

    struct Case {
        bytes pk;
        bytes message;
        bytes context;
        bytes signature;
    }

    function verifyCase(Run memory run, string memory group, string memory key, uint256 tcId)
        internal
        view
        returns (bool)
    {
        string memory signatureInterface = vm.parseJsonString(run.json, string.concat(group, ".signatureInterface"));
        Case memory c;
        c.pk = hexBytes(vm.parseJsonString(run.json, string.concat(key, ".pk")));
        c.message = hexBytes(vm.parseJsonString(run.json, string.concat(key, ".message")));
        c.signature = hexBytes(vm.parseJsonString(run.json, string.concat(key, ".signature")));
        if (eq(signatureInterface, "internal")) {
            return run.harness.verifyInternal(c.pk, c.message, c.signature);
        }
        c.context = hexBytes(vm.parseJsonString(run.json, string.concat(key, ".context")));
        string memory preHash = vm.parseJsonString(run.json, string.concat(group, ".preHash"));
        if (eq(preHash, "pure")) {
            return run.harness.verify(c.pk, c.message, c.context, c.signature);
        }
        assertTrue(eq(preHash, "preHash"), "unknown preHash mode");
        return verifyPrehashCase(run, c, tcId);
    }

    function verifyPrehashCase(Run memory run, Case memory c, uint256 tcId) internal view returns (bool) {
        string memory digestKey = string.concat(".", underscored(run.name), ".t", vm.toString(tcId));
        uint8 function_ = uint8(vm.parseJsonUint(run.digests, string.concat(digestKey, ".preHash")));
        bytes memory digest = hexBytes(vm.parseJsonString(run.digests, string.concat(digestKey, ".digest")));
        return run.harness.verifyPrehashed(c.pk, function_, digest, c.context, c.signature);
    }

    function groupKey(uint256 g) internal pure returns (string memory) {
        return string.concat(".testGroups[", vm.toString(g), "]");
    }

    function testKey(uint256 g, uint256 t) internal pure returns (string memory) {
        return string.concat(groupKey(g), ".tests[", vm.toString(t), "]");
    }

    function eq(string memory a, string memory b) internal pure returns (bool) {
        return keccak256(bytes(a)) == keccak256(bytes(b));
    }

    function underscored(string memory name) internal pure returns (string memory) {
        bytes memory out = bytes(name);
        for (uint256 i = 0; i < out.length; i++) {
            if (out[i] == "-") out[i] = "_";
        }
        return string(out);
    }
}

contract AcvpReferenceTest is AcvpRunner {
    function test_reference_SHA2_128s() public {
        runSet("SHA2-128s", new ReferenceHarness(ParameterSet.SHA2_128s));
    }

    function test_reference_SHA2_128f() public {
        runSet("SHA2-128f", new ReferenceHarness(ParameterSet.SHA2_128f));
    }

    function test_reference_SHA2_192s() public {
        runSet("SHA2-192s", new ReferenceHarness(ParameterSet.SHA2_192s));
    }

    function test_reference_SHA2_192f() public {
        runSet("SHA2-192f", new ReferenceHarness(ParameterSet.SHA2_192f));
    }

    function test_reference_SHA2_256s() public {
        runSet("SHA2-256s", new ReferenceHarness(ParameterSet.SHA2_256s));
    }

    function test_reference_SHA2_256f() public {
        runSet("SHA2-256f", new ReferenceHarness(ParameterSet.SHA2_256f));
    }
}

contract AcvpOptimisedTest is AcvpRunner {
    function test_optimised_SHA2_128s() public {
        runSet("SHA2-128s", new Harness_SHA2_128s());
    }

    function test_optimised_SHA2_128f() public {
        runSet("SHA2-128f", new Harness_SHA2_128f());
    }

    function test_optimised_SHA2_192s() public {
        runSet("SHA2-192s", new Harness_SHA2_192s());
    }

    function test_optimised_SHA2_192f() public {
        runSet("SHA2-192f", new Harness_SHA2_192f());
    }

    function test_optimised_SHA2_256s() public {
        runSet("SHA2-256s", new Harness_SHA2_256s());
    }

    function test_optimised_SHA2_256f() public {
        runSet("SHA2-256f", new Harness_SHA2_256f());
    }
}
