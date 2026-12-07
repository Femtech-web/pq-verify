// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {Test, console2} from "forge-std/Test.sol";
import {VerifyStatus} from "../contracts/crypto/VerifyStatus.sol";
import {VerifyHarness} from "./utils/VerifyHarness.sol";
import {LMSTestSigner} from "./utils/LMSTestSigner.sol";

/// Bedrock's verifier against two independent sources:
///  - the RFC 8554 Appendix F test cases, extracted byte for byte from the RFC text;
///  - a differential corpus whose expected verdicts come from Trail of Bits' lms-go.
contract LMSVectorsTest is Test {
    struct LmsVector {
        uint256 level;
        bytes message;
        bytes publicKey;
        bytes signature;
    }

    struct DiffCase {
        string label;
        bytes message;
        bytes publicKey;
        bytes signature;
        bool valid;
    }

    string internal constant LMS_VECTOR = "LmsVector(uint256 level,bytes message,bytes publicKey,bytes signature)";
    string internal constant DIFF_CASE =
        "DiffCase(string label,bytes message,bytes publicKey,bytes signature,bool valid)";

    VerifyHarness internal harness;
    string internal rfc;

    function setUp() public {
        harness = new VerifyHarness();
        rfc = vm.readFile(string.concat(vm.projectRoot(), "/test/vectors/rfc8554/vectors.json"));
    }

    function test_rfc8554_eachLevelVerifiesAsLms() public view {
        for (uint256 tc = 0; tc < 2; ++tc) {
            LmsVector[] memory levels =
                abi.decode(vm.parseJsonTypeArray(rfc, _case(tc, ".lms"), LMS_VECTOR), (LmsVector[]));
            assertEq(levels.length, 2);
            for (uint256 i = 0; i < levels.length; ++i) {
                VerifyStatus status = harness.lms(levels[i].publicKey, levels[i].message, levels[i].signature);
                assertEq(uint8(status), uint8(VerifyStatus.Valid), string.concat("RFC TC", vm.toString(tc + 1)));
            }
        }
    }

    function test_rfc8554_fullHssSignatureVerifies() public view {
        for (uint256 tc = 0; tc < 2; ++tc) {
            string memory base = _case(tc, ".hss");
            bytes memory pub = vm.parseJsonBytes(rfc, string.concat(base, ".publicKey"));
            bytes memory message = vm.parseJsonBytes(rfc, string.concat(base, ".message"));
            bytes memory sig = vm.parseJsonBytes(rfc, string.concat(base, ".signature"));
            assertEq(uint8(harness.hss(pub, message, sig)), uint8(VerifyStatus.Valid));

            message[0] ^= 0x01;
            assertEq(uint8(harness.hss(pub, message, sig)), uint8(VerifyStatus.RootMismatch));
            message[0] ^= 0x01;
            sig[sig.length - 1] ^= 0x01;
            assertTrue(harness.hss(pub, message, sig) != VerifyStatus.Valid);
            sig[sig.length - 1] ^= 0x01;
            assertTrue(harness.hss(pub, message, bytes.concat(sig, hex"00")) != VerifyStatus.Valid);
        }
    }

    function test_lmsgo_verdictsAgreeOnEveryCase() public {
        string memory json = vm.readFile(string.concat(vm.projectRoot(), "/test/vectors/lmsgo/vectors.json"));
        DiffCase[] memory cases = abi.decode(vm.parseJsonTypeArray(json, ".cases", DIFF_CASE), (DiffCase[]));
        uint256 valid;
        for (uint256 i = 0; i < cases.length; ++i) {
            VerifyStatus status = harness.lms(cases[i].publicKey, cases[i].message, cases[i].signature);
            assertEq(status == VerifyStatus.Valid, cases[i].valid, cases[i].label);
            if (cases[i].valid) ++valid;
        }
        assertEq(cases.length, 371);
        assertEq(valid, 21);
        emit log_named_uint("lms-go cases agreeing", cases.length);
    }

    /// H20 at its last leaf, the longest authentication path the corpus can afford to generate.
    function test_lmsgo_h20VerdictsAgree() public {
        string memory json = vm.readFile(string.concat(vm.projectRoot(), "/test/vectors/lmsgo/tall.json"));
        DiffCase[] memory cases = abi.decode(vm.parseJsonTypeArray(json, ".cases", DIFF_CASE), (DiffCase[]));
        for (uint256 i = 0; i < cases.length; ++i) {
            VerifyStatus status = harness.lms(cases[i].publicKey, cases[i].message, cases[i].signature);
            assertEq(status == VerifyStatus.Valid, cases[i].valid, cases[i].label);
        }
        assertTrue(cases[0].valid);
        assertEq(cases.length, 18);
    }

    /// Anchors the Solidity test signer used by the account tests to published
    /// RFC data: Test Case 2's H5/W8 child seed must rebuild its published key.
    function test_testSignerReproducesRfcTestCase2ChildKey() public {
        bytes memory seed = vm.parseJsonBytes(rfc, _case(1, ".privateKey.bottomSeed"));
        bytes memory id = vm.parseJsonBytes(rfc, _case(1, ".privateKey.bottomI"));
        bytes memory published = vm.parseJsonBytes(rfc, _case(1, ".lms[1].publicKey"));
        LMSTestSigner signer = new LMSTestSigner(4, bytes16(id), bytes32(seed));
        assertEq(signer.publicKey(), published);
        bytes memory message = "test signer output must verify";
        assertEq(uint8(harness.lms(published, message, signer.sign(7, message))), uint8(VerifyStatus.Valid));
    }

    function _case(uint256 tc, string memory field) internal pure returns (string memory) {
        return string.concat(".cases[", vm.toString(tc), "]", field);
    }
}
