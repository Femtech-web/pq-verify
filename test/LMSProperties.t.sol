// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {Test} from "forge-std/Test.sol";
import {IERC7913SignatureVerifier} from "../contracts/interfaces/IERC7913SignatureVerifier.sol";
import {ERC7913LMSVerifier} from "../contracts/adapters/ERC7913LMSVerifier.sol";
import {VerifyStatus} from "../contracts/crypto/VerifyStatus.sol";
import {VerifyHarness} from "./utils/VerifyHarness.sol";

/// Properties of the verifier on the Bedrock parameter set (H10/W4):
///  - every byte of the key, the digest and the signature is bound;
///  - malformed input is reported as a status, never as a revert;
///  - the leaf index is exactly the one the signature carries.
/// These are fuzzed properties, not proofs.
contract LMSPropertiesTest is Test {
    VerifyHarness internal harness;
    ERC7913LMSVerifier internal verifier;
    bytes internal pub;
    bytes32 internal digest;
    bytes internal sig;

    function setUp() public {
        harness = new VerifyHarness();
        verifier = new ERC7913LMSVerifier();
        string memory json = vm.readFile(string.concat(vm.projectRoot(), "/test/vectors/lmsgo/gas.json"));
        // sets[2] is LMS_SHA256_M32_H10 / LMOTS_SHA256_N32_W4
        assertEq(vm.parseJsonUint(json, ".sets[2].lmsType"), 6);
        assertEq(vm.parseJsonUint(json, ".sets[2].otsType"), 3);
        pub = vm.parseJsonBytes(json, ".sets[2].publicKey");
        digest = bytes32(vm.parseJsonBytes(json, ".sets[2].digests[5]"));
        sig = vm.parseJsonBytes(json, ".sets[2].signatures[5]");
    }

    function _status(bytes memory key, bytes32 hash, bytes memory signature) internal view returns (VerifyStatus) {
        return verifier.check(key, hash, signature);
    }

    function test_baselineIsValid() public view {
        assertEq(uint8(_status(pub, digest, sig)), uint8(VerifyStatus.Valid));
        assertEq(verifier.verify(pub, digest, sig), IERC7913SignatureVerifier.verify.selector);
    }

    function testFuzz_anySignatureByteChangeRejects(uint256 index, uint8 delta) public view {
        vm.assume(delta != 0);
        bytes memory s = bytes.concat(sig);
        index = bound(index, 0, s.length - 1);
        s[index] = bytes1(uint8(s[index]) ^ delta);
        assertTrue(_status(pub, digest, s) != VerifyStatus.Valid);
    }

    function testFuzz_anyKeyByteChangeRejects(uint256 index, uint8 delta) public view {
        vm.assume(delta != 0);
        bytes memory k = bytes.concat(pub);
        index = bound(index, 0, k.length - 1);
        k[index] = bytes1(uint8(k[index]) ^ delta);
        assertTrue(_status(k, digest, sig) != VerifyStatus.Valid);
    }

    function testFuzz_anyOtherDigestRejects(bytes32 other) public view {
        vm.assume(other != digest);
        assertEq(uint8(_status(pub, other, sig)), uint8(VerifyStatus.RootMismatch));
    }

    function testFuzz_truncationOrExtensionRejects(uint256 len) public view {
        len = bound(len, 0, sig.length + 64);
        vm.assume(len != sig.length);
        bytes memory s = new bytes(len);
        for (uint256 i = 0; i < len && i < sig.length; ++i) {
            s[i] = sig[i];
        }
        assertTrue(_status(pub, digest, s) != VerifyStatus.Valid);
    }

    function testFuzz_arbitraryInputNeverReverts(bytes calldata key, bytes32 hash, bytes calldata signature)
        public
        view
    {
        verifier.check(key, hash, signature);
        assertEq(verifier.verify(key, hash, signature), bytes4(0xffffffff));
        harness.hss(key, abi.encodePacked(hash), signature);
    }

    function testFuzz_wellFramedGarbageNeverReverts(uint32 q, bytes32 seed) public view {
        bytes memory s = bytes.concat(sig);
        for (uint256 i = 8; i < s.length; i += 32) {
            bytes32 word = keccak256(abi.encode(seed, i));
            for (uint256 j = 0; j < 32 && i + j < s.length; ++j) {
                s[i + j] = word[j];
            }
        }
        // Keep the embedded types so the hash path is exercised.
        s[4] = sig[4];
        s[5] = sig[5];
        s[6] = sig[6];
        s[7] = sig[7];
        uint256 t = 40 + 32 * 67;
        for (uint256 j = 0; j < 4; ++j) {
            s[t + j] = sig[t + j];
        }
        s[0] = bytes1(uint8(q >> 24));
        s[1] = bytes1(uint8(q >> 16));
        s[2] = bytes1(uint8(q >> 8));
        s[3] = bytes1(uint8(q));
        VerifyStatus status = _status(pub, digest, s);
        assertTrue(status == VerifyStatus.RootMismatch || status == VerifyStatus.LeafOutOfRange);
        if (q >= 1024) assertEq(uint8(status), uint8(VerifyStatus.LeafOutOfRange));
    }

    function test_hssLevelCountOverflowIsAStatus() public view {
        bytes memory key = bytes.concat(bytes4(uint32(1)), pub);
        bytes memory s = bytes.concat(bytes4(type(uint32).max), sig);
        assertEq(uint8(harness.hss(key, abi.encodePacked(digest), s)), uint8(VerifyStatus.LevelMismatch));
    }

    function test_hssSingleLevelMatchesLms() public view {
        bytes memory key = bytes.concat(bytes4(uint32(1)), pub);
        bytes memory s = bytes.concat(bytes4(0), sig);
        assertEq(uint8(harness.hss(key, abi.encodePacked(digest), s)), uint8(VerifyStatus.Valid));
        assertEq(
            uint8(harness.hss(key, abi.encodePacked(digest), bytes.concat(s, hex"00"))),
            uint8(VerifyStatus.SignatureLength)
        );
    }

    function test_statusNamesTheFailingRule() public view {
        bytes memory s = bytes.concat(sig);
        assertEq(uint8(_status(hex"00", digest, s)), uint8(VerifyStatus.PublicKeyLength));
        bytes memory k = bytes.concat(pub);
        k[3] = 0x0a;
        assertEq(uint8(_status(k, digest, s)), uint8(VerifyStatus.UnsupportedLmsType));
        k = bytes.concat(pub);
        k[7] = 0x05;
        assertEq(uint8(_status(k, digest, s)), uint8(VerifyStatus.UnsupportedOtsType));
        s[7] = 0x04;
        assertEq(uint8(_status(pub, digest, s)), uint8(VerifyStatus.OtsTypeMismatch));
        s = bytes.concat(sig);
        s[40 + 32 * 67 + 3] = 0x07;
        assertEq(uint8(_status(pub, digest, s)), uint8(VerifyStatus.LmsTypeMismatch));
        s = bytes.concat(sig);
        s[2] = 0x04;
        assertEq(uint8(_status(pub, digest, s)), uint8(VerifyStatus.LeafOutOfRange));
        assertEq(uint8(_status(pub, digest, bytes.concat(sig, hex"00"))), uint8(VerifyStatus.SignatureLength));
    }
}
