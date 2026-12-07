// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {Test} from "forge-std/Test.sol";
import {MLDSA44Verifier} from "../src/MLDSA44Verifier.sol";
import {unpackZPacked, unpackHFast} from "../src/Decode.sol";
import {ERC7913MLDSA44Verifier} from "pq-core/experimental/ERC7913MLDSA44Verifier.sol";

contract RuntimeData {
    constructor(bytes memory code) {
        assembly ("memory-safe") { return(add(code, 32), mload(code)) }
    }
}

contract MLDSAIntegrationTest is Test {
    MLDSA44Verifier private core;
    address private helper;

    function setUp() public {
        bytes memory encoded = bytes(vm.readFile("helpers/f1600_170.hex"));
        uint256 end = encoded.length;
        while (end > 0 && uint8(encoded[end - 1]) <= 32) --end;
        assembly ("memory-safe") { mstore(encoded, end) }
        string memory hexCode = string(encoded);
        helper = address(new RuntimeData(vm.parseBytes(string.concat("0x", hexCode))));
        core = new MLDSA44Verifier(helper);
    }

    function _bytes(string memory vectors, string memory prefix, string memory field)
        private
        view
        returns (bytes memory)
    {
        return vm.parseJsonBytes(vectors, string.concat(prefix, ".", field));
    }

    function _case(string memory vectors, string memory prefix) private {
        bytes memory key = _bytes(vectors, prefix, "publicKey");
        bytes memory blob = _bytes(vectors, prefix, "preparedBlob");
        bytes memory message = _bytes(vectors, prefix, "message");
        bytes memory signature = _bytes(vectors, prefix, "signature");
        bool expected = vm.parseJsonBool(vectors, string.concat(prefix, ".expected"));
        address prepared = address(new RuntimeData(blob));
        assertEq(core.verify(prepared, message, signature), expected, prefix);
        assertEq(key.length, 1312);
    }

    function test_officialNistAnswers() public {
        string memory vectors = vm.readFile("test/vectors/verification.json");
        uint256 count = vm.parseJsonUint(vectors, ".nistCaseCount");
        assertEq(count, 34);
        for (uint256 i; i < count; ++i) {
            _case(vectors, string.concat(".nistCases[", vm.toString(i), "]"));
        }
    }

    function test_derivedDigestAndAdversarialCases() public {
        string memory vectors = vm.readFile("test/vectors/verification.json");
        uint256 count = vm.parseJsonUint(vectors, ".derivedCaseCount");
        assertEq(count, 13);
        for (uint256 i; i < count; ++i) {
            _case(vectors, string.concat(".derivedCases[", vm.toString(i), "]"));
        }
    }

    function test_exactStrictNormBoundaries() public view {
        string memory vectors = vm.readFile("test/vectors/verification.json");
        for (uint256 i; i < 4; ++i) {
            string memory path = string.concat(".normCases[", vm.toString(i), "]");
            (, bool ok) = unpackZPacked(_bytes(vectors, path, "encoding"));
            assertEq(ok, vm.parseJsonBool(vectors, string.concat(path, ".expected")));
        }
        bytes memory hints = new bytes(84);
        (bool valid,,) = unpackHFast(hints);
        assertTrue(valid);
        hints[0] = bytes1(uint8(1));
        (valid,,) = unpackHFast(hints);
        assertFalse(valid, "nonzero unused hint padding");
    }

    function _adapter()
        private
        returns (ERC7913MLDSA44Verifier adapter, address prepared, bytes memory key, bytes memory sig, bytes32 digest)
    {
        string memory vectors = vm.readFile("test/vectors/verification.json");
        string memory path = ".derivedCases[0]";
        key = _bytes(vectors, path, "publicKey");
        sig = _bytes(vectors, path, "signature");
        digest = bytes32(_bytes(vectors, path, "message"));
        prepared = address(new RuntimeData(_bytes(vectors, path, "preparedBlob")));
        adapter = new ERC7913MLDSA44Verifier(address(core), address(core).codehash, prepared, prepared.codehash, key);
    }

    function test_adapterExactKeyDigestAndEncoding() public {
        (ERC7913MLDSA44Verifier adapter,, bytes memory key, bytes memory sig, bytes32 digest) = _adapter();
        assertEq(bytes32(adapter.verify(key, digest, sig)), bytes32(bytes4(0x024ad318)));
        assertEq(bytes32(adapter.verify(key, bytes32(uint256(digest) ^ 1), sig)), bytes32(bytes4(0xffffffff)));
        key[10] ^= bytes1(uint8(1));
        assertEq(bytes32(adapter.verify(key, digest, sig)), bytes32(bytes4(0xffffffff)));
        assertEq(bytes32(adapter.verify("", digest, sig)), bytes32(bytes4(0xffffffff)));
    }

    function test_changedBlobCoreAndHelperFailClosed() public {
        (ERC7913MLDSA44Verifier adapter, address prepared, bytes memory key, bytes memory sig, bytes32 digest) =
            _adapter();
        bytes memory originalBlob = prepared.code;
        vm.etch(prepared, hex"00");
        assertEq(bytes32(adapter.verify(key, digest, sig)), bytes32(bytes4(0xffffffff)));
        vm.etch(prepared, originalBlob);
        bytes memory originalCore = address(core).code;
        vm.etch(address(core), hex"600160005260206000f3");
        assertEq(bytes32(adapter.verify(key, digest, sig)), bytes32(bytes4(0xffffffff)));
        vm.etch(address(core), originalCore);
        vm.etch(helper, hex"00");
        assertEq(bytes32(adapter.verify(key, digest, sig)), bytes32(bytes4(0xffffffff)));
    }

    function test_registrationStructureAndDegenerateFloors() public {
        (, address prepared, bytes memory key,,) = _adapter();
        vm.expectRevert(ERC7913MLDSA44Verifier.InvalidRegistration.selector);
        new ERC7913MLDSA44Verifier(address(core), bytes32(0), prepared, prepared.codehash, key);
        vm.expectRevert(ERC7913MLDSA44Verifier.InvalidRegistration.selector);
        new ERC7913MLDSA44Verifier(address(core), address(core).codehash, prepared, bytes32(0), key);
        for (uint256 i = 32; i < key.length; ++i) {
            key[i] = bytes1(0);
        }
        vm.expectRevert(ERC7913MLDSA44Verifier.InvalidRegistration.selector);
        new ERC7913MLDSA44Verifier(address(core), address(core).codehash, prepared, prepared.codehash, key);
        for (uint256 i = 32; i < key.length; ++i) {
            key[i] = bytes1(uint8(255));
        }
        vm.expectRevert(ERC7913MLDSA44Verifier.InvalidRegistration.selector);
        new ERC7913MLDSA44Verifier(address(core), address(core).codehash, prepared, prepared.codehash, key);
    }

    function test_negativeControlUnvalidatedCorrectSizeBlobCanForge() public {
        // Deliberately bypass the mandatory trusted-client validator. This must
        // demonstrate the boundary, not be described as a safe registration.
        string memory vectors = vm.readFile("test/vectors/verification.json");
        bytes memory blob = _bytes(vectors, ".unsafeBlobControl", "preparedBlob");
        address prepared = address(new RuntimeData(blob));
        bytes memory message = _bytes(vectors, ".unsafeBlobControl", "message");
        bytes memory sig = _bytes(vectors, ".unsafeBlobControl", "signature");
        assertEq(blob.length, 20545);
        assertTrue(core.verify(prepared, message, sig), "public forgery shows why size alone is insufficient");
        bytes memory key = _bytes(vectors, ".unsafeBlobControl", "rawPublicKey");
        ERC7913MLDSA44Verifier unsafe =
            new ERC7913MLDSA44Verifier(address(core), address(core).codehash, prepared, prepared.codehash, key);
        assertEq(
            bytes32(unsafe.verify(key, bytes32(message), sig)),
            bytes32(bytes4(0x024ad318)),
            "unsafe owner setup can bypass client registration"
        );
    }
}
