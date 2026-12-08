// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {Test} from "forge-std/Test.sol";
import {ERC7913LMSVerifier} from "../contracts/adapters/ERC7913LMSVerifier.sol";

/// Signatures from the demo's browser LMS signer (demo/src/lib/lms) must verify onchain,
/// and every altered case in the fixture must be rejected.
contract BrowserSignerTest is Test {
    ERC7913LMSVerifier private verifier = new ERC7913LMSVerifier();

    function test_browserSignerFixtureVerdicts() public view {
        string memory json = vm.readFile("test/vectors/browser-signer/vectors.json");
        uint256 valid;
        for (uint256 i; vm.keyExistsJson(json, string.concat(".cases[", vm.toString(i), "]")); ++i) {
            string memory path = string.concat(".cases[", vm.toString(i), "]");
            bytes memory key = vm.parseJsonBytes(json, string.concat(path, ".publicKey"));
            bytes32 message = bytes32(vm.parseJsonBytes(json, string.concat(path, ".message")));
            bytes memory signature = vm.parseJsonBytes(json, string.concat(path, ".signature"));
            bool expected = vm.parseJsonBool(json, string.concat(path, ".valid"));
            bool accepted = verifier.verify(key, message, signature) == verifier.verify.selector;
            assertEq(accepted, expected, vm.parseJsonString(json, string.concat(path, ".label")));
            if (accepted) ++valid;
        }
        assertEq(valid, 32);
    }
}
