// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {Test} from "forge-std/Test.sol";
import {MLDSA44Verifier} from "../src/MLDSA44Verifier.sol";
import {ERC7913MLDSA44Verifier} from "pq-core/experimental/ERC7913MLDSA44Verifier.sol";
import {ERC7913CompositeVerifier} from "pq-core/experimental/ERC7913CompositeVerifier.sol";
import {IERC7913SignatureVerifier} from "pq-core/interfaces/IERC7913SignatureVerifier.sol";

contract CompositeRuntimeData {
    constructor(bytes memory code) {
        assembly ("memory-safe") { return(add(code, 32), mload(code)) }
    }
}

contract CompositeVerifierTest is Test {
    bytes4 private constant VALID = 0x024ad318;
    bytes4 private constant INVALID = 0xffffffff;
    uint256 private constant ECDSA_KEY = 0xa11ce;
    uint256 private constant HALF_ORDER = 0x7fffffffffffffffffffffffffffffff5d576e7357a4501ddfe92f46681b20a0;
    uint256 private constant ORDER = 0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141;

    ERC7913CompositeVerifier private composite;
    bytes private mldsaKey;
    bytes private mldsaSignature;
    bytes32 private digest;

    function setUp() public {
        bytes memory encoded = bytes(vm.readFile("helpers/f1600_170.hex"));
        uint256 end = encoded.length;
        while (end > 0 && uint8(encoded[end - 1]) <= 32) --end;
        assembly ("memory-safe") { mstore(encoded, end) }
        address helper = address(new CompositeRuntimeData(vm.parseBytes(string.concat("0x", string(encoded)))));
        MLDSA44Verifier core = new MLDSA44Verifier(helper);

        string memory vectors = vm.readFile("test/vectors/verification.json");
        mldsaKey = vm.parseJsonBytes(vectors, ".derivedCases[0].publicKey");
        mldsaSignature = vm.parseJsonBytes(vectors, ".derivedCases[0].signature");
        digest = bytes32(vm.parseJsonBytes(vectors, ".derivedCases[0].message"));
        address prepared =
            address(new CompositeRuntimeData(vm.parseJsonBytes(vectors, ".derivedCases[0].preparedBlob")));
        ERC7913MLDSA44Verifier mldsa =
            new ERC7913MLDSA44Verifier(address(core), address(core).codehash, prepared, prepared.codehash, mldsaKey);
        composite = new ERC7913CompositeVerifier(mldsa);
    }

    function _key(address signer) private view returns (bytes memory) {
        return abi.encodePacked(signer, mldsaKey);
    }

    function _ecdsa(uint256 privateKey, bytes32 hash) private pure returns (bytes memory) {
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(privateKey, hash);
        return abi.encodePacked(r, s, v);
    }

    function _verify(bytes memory key, bytes32 hash, bytes memory signature) private view returns (bytes4) {
        return composite.verify(key, hash, signature);
    }

    function test_acceptsOnlyWhenBothSignaturesAreValid() public view {
        bytes memory key = _key(vm.addr(ECDSA_KEY));
        assertEq(_verify(key, digest, abi.encodePacked(_ecdsa(ECDSA_KEY, digest), mldsaSignature)), VALID);
    }

    function test_validECDSAAloneIsNotEnough() public view {
        bytes memory key = _key(vm.addr(ECDSA_KEY));
        bytes memory brokenMLDSA = mldsaSignature;
        brokenMLDSA[100] ^= 0x01;
        assertEq(_verify(key, digest, abi.encodePacked(_ecdsa(ECDSA_KEY, digest), brokenMLDSA)), INVALID);
        assertEq(_verify(key, digest, abi.encodePacked(_ecdsa(ECDSA_KEY, digest), new bytes(2420))), INVALID);
    }

    function test_validMLDSAAloneIsNotEnough() public view {
        bytes memory key = _key(vm.addr(ECDSA_KEY));
        assertEq(_verify(key, digest, abi.encodePacked(_ecdsa(0xb0b, digest), mldsaSignature)), INVALID);
        assertEq(_verify(key, digest, abi.encodePacked(new bytes(65), mldsaSignature)), INVALID);
        bytes32 other = keccak256("another instruction");
        assertEq(_verify(key, digest, abi.encodePacked(_ecdsa(ECDSA_KEY, other), mldsaSignature)), INVALID);
    }

    function test_bothHalvesMustCoverTheSameDigest() public view {
        bytes memory key = _key(vm.addr(ECDSA_KEY));
        bytes32 other = bytes32(uint256(digest) ^ 1);
        assertEq(_verify(key, other, abi.encodePacked(_ecdsa(ECDSA_KEY, other), mldsaSignature)), INVALID);
    }

    function test_rejectsMalleableAndMalformedECDSA() public view {
        bytes memory key = _key(vm.addr(ECDSA_KEY));
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(ECDSA_KEY, digest);
        assertLe(uint256(s), HALF_ORDER);
        bytes32 highS = bytes32(ORDER - uint256(s));
        uint8 flipped = v == 27 ? 28 : 27;
        assertEq(_verify(key, digest, abi.encodePacked(r, highS, flipped, mldsaSignature)), INVALID);
        assertEq(_verify(key, digest, abi.encodePacked(r, s, uint8(0), mldsaSignature)), INVALID);
        assertEq(_verify(_key(address(0)), digest, abi.encodePacked(r, s, v, mldsaSignature)), INVALID);
    }

    function test_rejectsWrongLengthsAndOtherMLDSAKeys() public view {
        bytes memory signature = abi.encodePacked(_ecdsa(ECDSA_KEY, digest), mldsaSignature);
        assertEq(_verify(abi.encodePacked(vm.addr(ECDSA_KEY)), digest, signature), INVALID);
        assertEq(_verify(abi.encodePacked(_key(vm.addr(ECDSA_KEY)), hex"00"), digest, signature), INVALID);
        assertEq(_verify(_key(vm.addr(ECDSA_KEY)), digest, abi.encodePacked(signature, hex"00")), INVALID);
        assertEq(_verify(_key(vm.addr(ECDSA_KEY)), digest, mldsaSignature), INVALID);
        bytes memory otherKey = _key(vm.addr(ECDSA_KEY));
        otherKey[40] ^= 0x01;
        assertEq(_verify(otherKey, digest, signature), INVALID);
    }

    function test_constructorRequiresDeployedVerifier() public {
        vm.expectRevert(ERC7913CompositeVerifier.InvalidVerifier.selector);
        new ERC7913CompositeVerifier(IERC7913SignatureVerifier(address(0xdead)));
    }

    function test_fuzzForeignECDSAKeysNeverPass(uint256 privateKey) public view {
        privateKey = bound(privateKey, 1, ORDER - 1);
        vm.assume(privateKey != ECDSA_KEY);
        bytes memory key = _key(vm.addr(ECDSA_KEY));
        assertEq(_verify(key, digest, abi.encodePacked(_ecdsa(privateKey, digest), mldsaSignature)), INVALID);
    }
}
