// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity ^0.8.24;

import "./Harness.sol";
import {ParameterSet} from "../../src/SLHDSAReference.sol";

/// The six SHA-2 parameter sets: names, packed parameters and harnesses.
library Sets {
    uint256 internal constant COUNT = 6;

    function name(uint256 i) internal pure returns (string memory) {
        string[6] memory names = ["SHA2-128s", "SHA2-128f", "SHA2-192s", "SHA2-192f", "SHA2-256s", "SHA2-256f"];
        return names[i];
    }

    function params(uint256 i) internal pure returns (uint256) {
        uint256[6] memory packed = [
            SLHDSA_SHA2_128s.PARAMS,
            SLHDSA_SHA2_128f.PARAMS,
            SLHDSA_SHA2_192s.PARAMS,
            SLHDSA_SHA2_192f.PARAMS,
            SLHDSA_SHA2_256s.PARAMS,
            SLHDSA_SHA2_256f.PARAMS
        ];
        return packed[i];
    }

    function optimised(uint256 i) internal returns (IHarness) {
        if (i == 0) return new Harness_SHA2_128s();
        if (i == 1) return new Harness_SHA2_128f();
        if (i == 2) return new Harness_SHA2_192s();
        if (i == 3) return new Harness_SHA2_192f();
        if (i == 4) return new Harness_SHA2_256s();
        return new Harness_SHA2_256f();
    }

    function referenceHarness(uint256 i) internal returns (IHarness) {
        return new ReferenceHarness(ParameterSet(i));
    }
}
