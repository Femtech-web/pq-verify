// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {Test} from "forge-std/Test.sol";
import {VerifyHarness} from "./utils/VerifyHarness.sol";
import {ERC7913LMSVerifier} from "../contracts/adapters/ERC7913LMSVerifier.sol";
import {ERC7913HSSVerifier} from "../contracts/adapters/ERC7913HSSVerifier.sol";
import {VerifyStatus} from "../contracts/crypto/VerifyStatus.sol";

/// @dev Independent lms-go fixtures, including labelled root-consistent sparse
/// tall paths. Sparse cases do not claim a complete honest tall-tree key.
contract ParameterCoverageTest is Test {
    struct Vector {
        string label;
        bytes message;
        bytes publicKey;
        bytes signature;
    }

    string internal constant VECTOR = "Vector(string label,bytes message,bytes publicKey,bytes signature)";
    VerifyHarness internal harness;
    ERC7913LMSVerifier internal lms;
    ERC7913HSSVerifier internal hss;

    function setUp() public {
        harness = new VerifyHarness();
        lms = new ERC7913LMSVerifier();
        hss = new ERC7913HSSVerifier();
    }

    function test_all20ParameterPairsAtFirstMiddleAndLastLeaves() public view {
        Vector[] memory vectors = _vectors(".lms");
        assertEq(vectors.length, 68);
        uint256[20] memory counts;
        for (uint256 i; i < vectors.length; ++i) {
            Vector memory v = vectors[i];
            uint256 lt = _u32(v.publicKey, 0);
            uint256 ot = _u32(v.publicKey, 4);
            uint256 height = (lt - 4) * 5;
            uint256 q = _u32(v.signature, 0);
            if (i < 60) {
                uint256 expectedQ =
                    i % 3 == 0 ? 0 : i % 3 == 1 ? uint256(1) << (height - 1) : (uint256(1) << height) - 1;
                assertEq(q, expectedQ, v.label);
                ++counts[(lt - 5) * 4 + ot - 1];
            }
            assertEq(uint8(harness.lms(v.publicKey, v.message, v.signature)), uint8(VerifyStatus.Valid), v.label);
            assertEq(lms.verify(v.publicKey, bytes32(v.message), v.signature), bytes4(0x024ad318), v.label);
            v.signature[v.signature.length - 1] ^= 0x01;
            assertEq(lms.verify(v.publicKey, bytes32(v.message), v.signature), bytes4(0xffffffff), v.label);
            v.signature[v.signature.length - 1] ^= 0x01;
            assertEq(lms.verify(v.publicKey, bytes32(v.message) ^ bytes32(uint256(1)), v.signature), bytes4(0xffffffff));
            _sameStatus(
                lms.check(v.publicKey, bytes32(v.message), bytes.concat(v.signature, hex"00")),
                VerifyStatus.SignatureLength
            );
            _setU32(v.signature, 0, uint32(uint256(1) << height));
            _sameStatus(lms.check(v.publicKey, bytes32(v.message), v.signature), VerifyStatus.LeafOutOfRange);
        }
        for (uint256 i; i < counts.length; ++i) {
            assertEq(counts[i], 3, "missing parameter/index tuple");
        }
    }

    function test_fullTreeH5H10FixturesAndTruncatedMalformedInputs() public view {
        Vector[] memory vectors = _vectors(".lms");
        for (uint256 i = 60; i < 68; ++i) {
            Vector memory v = vectors[i];
            assertEq(uint8(harness.lms(v.publicKey, v.message, v.signature)), uint8(VerifyStatus.Valid), v.label);
            assertEq(_u32(v.publicKey, 0), i < 64 ? 5 : 6);
            assertEq(_u32(v.publicKey, 4), (i - 60) % 4 + 1);
            assertEq(_u32(v.signature, 0), 0);
            bytes memory truncated = new bytes(v.signature.length - 1);
            for (uint256 n; n < truncated.length; ++n) {
                truncated[n] = v.signature[n];
            }
            _sameStatus(lms.check(v.publicKey, bytes32(v.message), truncated), VerifyStatus.SignatureLength);
            _setU32(v.publicKey, 4, 0);
            _sameStatus(lms.check(v.publicKey, bytes32(v.message), v.signature), VerifyStatus.UnsupportedOtsType);
        }
    }

    function test_hssLevels1Through8WithMixedLmotsAndLateFailures() public view {
        Vector[] memory vectors = _vectors(".hss");
        assertEq(vectors.length, 8);
        for (uint256 i; i < vectors.length; ++i) {
            Vector memory v = vectors[i];
            assertEq(_u32(v.publicKey, 0), i + 1);
            assertEq(_u32(v.signature, 0), i);
            assertEq(uint8(harness.hss(v.publicKey, v.message, v.signature)), uint8(VerifyStatus.Valid), v.label);
            assertEq(hss.verify(v.publicKey, bytes32(v.message), v.signature), bytes4(0x024ad318), v.label);
            v.signature[v.signature.length - 1] ^= 0x01;
            _sameStatus(hss.check(v.publicKey, bytes32(v.message), v.signature), VerifyStatus.RootMismatch, v.label);
            v.signature[v.signature.length - 1] ^= 0x01;
            assertEq(hss.verify(v.publicKey, bytes32(v.message) ^ bytes32(uint256(1)), v.signature), bytes4(0xffffffff));
            _sameStatus(
                hss.check(v.publicKey, bytes32(v.message), bytes.concat(v.signature, hex"00")),
                VerifyStatus.SignatureLength
            );
            // Walk the canonical fixture framing only, independently of HSS.
            uint256 offset = 4;
            uint256 lastChild;
            for (uint256 parent; parent < i; ++parent) {
                uint256 length = _encodedLength(v.signature, offset);
                lastChild = offset + length;
                assertEq(_u32(v.signature, offset), 0, "child certificate leaf");
                offset = lastChild + 56;
            }
            assertEq(_u32(v.signature, offset), 1, "final instruction leaf");
            _setU32(v.signature, offset, 32);
            _sameStatus(hss.check(v.publicKey, bytes32(v.message), v.signature), VerifyStatus.LeafOutOfRange);
            _setU32(v.signature, offset, 1);
            if (lastChild != 0) {
                v.signature[lastChild + 8] ^= 0x01;
                _sameStatus(hss.check(v.publicKey, bytes32(v.message), v.signature), VerifyStatus.RootMismatch);
                v.signature[lastChild + 8] ^= 0x01;
            }
            _setU32(v.signature, 0, uint32(i + 1));
            _sameStatus(hss.check(v.publicKey, bytes32(v.message), v.signature), VerifyStatus.LevelMismatch);
            _setU32(v.publicKey, 0, 9);
            _sameStatus(hss.check(v.publicKey, bytes32(v.message), v.signature), VerifyStatus.UnsupportedLevels);
        }
    }

    function _vectors(string memory section) internal view returns (Vector[] memory) {
        string memory corpus = vm.readFile(string.concat(vm.projectRoot(), "/test/vectors/coverage.json"));
        return abi.decode(vm.parseJsonTypeArray(corpus, section, VECTOR), (Vector[]));
    }

    function _sameStatus(VerifyStatus observed, VerifyStatus expected) internal pure {
        assertEq(uint8(observed), uint8(expected));
    }

    function _sameStatus(VerifyStatus observed, VerifyStatus expected, string memory label) internal pure {
        assertEq(uint8(observed), uint8(expected), label);
    }

    function _u32(bytes memory value, uint256 offset) internal pure returns (uint32) {
        return (uint32(uint8(value[offset])) << 24) | (uint32(uint8(value[offset + 1])) << 16)
            | (uint32(uint8(value[offset + 2])) << 8) | uint32(uint8(value[offset + 3]));
    }

    function _setU32(bytes memory value, uint256 offset, uint32 number) internal pure {
        value[offset] = bytes1(uint8(number >> 24));
        value[offset + 1] = bytes1(uint8(number >> 16));
        value[offset + 2] = bytes1(uint8(number >> 8));
        value[offset + 3] = bytes1(uint8(number));
    }

    function _encodedLength(bytes memory signature, uint256 offset) internal pure returns (uint256) {
        uint32 ot = _u32(signature, offset + 4);
        uint256 p = ot == 1 ? 265 : ot == 2 ? 133 : ot == 3 ? 67 : 34;
        uint256 height = (_u32(signature, offset + 40 + 32 * p) - 4) * 5;
        return 44 + 32 * (p + height);
    }
}
