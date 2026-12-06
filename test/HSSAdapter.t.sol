// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {Test} from "forge-std/Test.sol";
import {ERC7913HSSVerifier} from "../contracts/adapters/ERC7913HSSVerifier.sol";

contract HSSAdapterTest is Test {
    function test_singleLevelDigestConventionAndCanonicalRejection() public {
        string memory json = vm.readFile(string.concat(vm.projectRoot(), "/test/vectors/lmsgo/gas.json"));
        bytes memory key = bytes.concat(bytes4(uint32(1)), vm.parseJsonBytes(json, ".sets[2].publicKey"));
        bytes32 digest = bytes32(vm.parseJsonBytes(json, ".sets[2].digests[5]"));
        bytes memory sig = bytes.concat(bytes4(0), vm.parseJsonBytes(json, ".sets[2].signatures[5]"));
        ERC7913HSSVerifier verifier = new ERC7913HSSVerifier();
        assertEq(verifier.verify(key, digest, sig), bytes4(0x024ad318));
        assertEq(verifier.verify(key, digest ^ bytes32(uint256(1)), sig), bytes4(0xffffffff));
        assertEq(verifier.verify(key, digest, bytes.concat(sig, hex"00")), bytes4(0xffffffff));
        assertEq(verifier.verify("", digest, sig), bytes4(0xffffffff));
    }
}
