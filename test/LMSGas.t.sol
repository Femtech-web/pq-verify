// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {Test} from "forge-std/Test.sol";
import {IERC7913SignatureVerifier} from "../contracts/interfaces/IERC7913SignatureVerifier.sol";
import {ERC7913LMSVerifier} from "../contracts/adapters/ERC7913LMSVerifier.sol";

/// Measures one call in a fresh frame, so the figure does not depend on the
/// test's own memory (which holds the checkout path and the fixture).
contract GasProbe {
    function measure(IERC7913SignatureVerifier verifier, bytes calldata key, bytes32 digest, bytes calldata sig)
        external
        view
        returns (uint256 used, bytes4 magic)
    {
        uint256 start = gasleft();
        magic = verifier.verify(key, digest, sig);
        used = start - gasleft();
    }
}

/// Execution gas of the ERC-7913 LMS adapter, per parameter set, over 32
/// signatures each (LM-OTS cost depends on the digest). Results go to
/// evidence/lms-gas.json. Calldata and intrinsic transaction gas are
/// not included; those are measured on a separate transaction receipt.
contract LMSGasTest is Test {
    struct GasSet {
        bytes[] digests;
        uint256 lmsType;
        uint256 otsType;
        bytes publicKey;
        bytes[] signatures;
    }

    function test_gasPerParameterSet() public {
        ERC7913LMSVerifier verifier = new ERC7913LMSVerifier();
        GasProbe probe = new GasProbe();
        string memory json = vm.readFile(string.concat(vm.projectRoot(), "/test/vectors/lmsgo/gas.json"));
        GasSet[] memory sets = abi.decode(
            vm.parseJsonTypeArray(
                json,
                ".sets",
                "GasSet(bytes[] digests,uint256 lmsType,uint256 otsType,bytes publicKey,bytes[] signatures)"
            ),
            (GasSet[])
        );
        string memory out;
        for (uint256 s = 0; s < sets.length; ++s) {
            GasSet memory set = sets[s];
            uint256 lo = type(uint256).max;
            uint256 hi;
            uint256 total;
            for (uint256 i = 0; i < set.signatures.length; ++i) {
                bytes32 digest = bytes32(set.digests[i]);
                (uint256 used, bytes4 magic) = probe.measure(verifier, set.publicKey, digest, set.signatures[i]);
                assertEq(magic, IERC7913SignatureVerifier.verify.selector);
                assertEq(
                    verifier.verify(set.publicKey, digest ^ bytes32(uint256(1)), set.signatures[i]), bytes4(0xffffffff)
                );
                if (used < lo) lo = used;
                if (used > hi) hi = used;
                total += used;
            }
            string memory key = string.concat("lms", vm.toString(set.lmsType), "_ots", vm.toString(set.otsType));
            vm.serializeUint(key, "lmsType", set.lmsType);
            vm.serializeUint(key, "otsType", set.otsType);
            vm.serializeUint(key, "signatureBytes", set.signatures[0].length);
            vm.serializeUint(key, "samples", set.signatures.length);
            vm.serializeUint(key, "minGas", lo);
            vm.serializeUint(key, "maxGas", hi);
            string memory row = vm.serializeUint(key, "meanGas", total / set.signatures.length);
            out = vm.serializeString("sets", key, row);
            emit log_named_string(
                key,
                string.concat(
                    vm.toString(lo), " / ", vm.toString(total / set.signatures.length), " / ", vm.toString(hi)
                )
            );
        }
        vm.writeJson(out, string.concat(vm.projectRoot(), "/evidence/lms-gas.json"));
    }
}
