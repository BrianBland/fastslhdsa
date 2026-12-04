// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity ^0.8.24;

import {Fixtures, Case} from "./utils/Test.sol";
import {SLHDSA_SHA2_128s} from "../src/SLHDSA_SHA2_128s.sol";

/// Fuzzed calls that change one bit of the signature, message, context or
/// public key of a valid signature and record any acceptance.
contract MutationHandler {
    Case internal valid;
    bool public acceptedChanged;
    uint256 public calls;

    constructor(Case memory c) {
        valid = c;
    }

    function mutate(uint8 field, uint256 bit) external {
        Case memory c = valid;
        bytes memory target =
            field % 4 == 0 ? c.signature : field % 4 == 1 ? c.message : field % 4 == 2 ? c.context : c.pk;
        if (target.length == 0) return;
        target = bytes.concat(target);
        target[(bit / 8) % target.length] ^= bytes1(uint8(1 << (bit % 8)));
        if (field % 4 == 0) c.signature = target;
        else if (field % 4 == 1) c.message = target;
        else if (field % 4 == 2) c.context = target;
        else c.pk = target;
        calls++;
        if (this.verify(c.pk, c.message, c.context, c.signature)) acceptedChanged = true;
    }

    function verify(bytes calldata pk, bytes calldata message, bytes calldata context, bytes calldata signature)
        external
        view
        returns (bool)
    {
        return SLHDSA_SHA2_128s.verify(pk, message, context, signature);
    }
}

contract InvariantTest is Fixtures {
    MutationHandler internal handler;

    function setUp() public {
        handler = new MutationHandler(loadCase(vm.readFile(fixturePath("SHA2-128s")), 3));
    }

    function invariant_noChangedInputAccepted() public view {
        assertFalse(handler.acceptedChanged(), "a changed input verified");
    }
}
