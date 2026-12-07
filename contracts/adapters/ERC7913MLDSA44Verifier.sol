// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {IERC7913SignatureVerifier} from "../interfaces/IERC7913SignatureVerifier.sol";

interface IPreparedMLDSA44 {
    function verify(address preparedKey, bytes calldata message, bytes calldata signature) external view returns (bool);
}

/// @notice Experimental per-key ML-DSA-44, Pure mode, empty context ERC-7913 adapter.
/// @dev Trusted-client registration MUST bind a retained KeyGen seed to the raw
/// public key and independently derive the complete prepared blob before deploy.
/// This constructor pins those approved bytes; it cannot prove their derivation.
/// An unreviewed deployment is not a generic raw-public-key verifier. See MLDSA.md.
contract ERC7913MLDSA44Verifier is IERC7913SignatureVerifier {
    address public immutable core;
    address public immutable preparedKey;
    bytes32 public immutable coreCodeHash;
    bytes32 public immutable preparedKeyCodeHash;
    bytes32 public immutable rawKeyHash;

    error InvalidRegistration();

    constructor(
        address core_,
        bytes32 coreCodeHash_,
        address preparedKey_,
        bytes32 preparedKeyCodeHash_,
        bytes memory key
    ) {
        if (
            key.length != 1312 || !_passesDegeneracyFloor(key) || core_.code.length == 0
                || preparedKey_.code.length != 20545 || core_.codehash != coreCodeHash_
                || preparedKey_.codehash != preparedKeyCodeHash_ || preparedKey_.code[0] != bytes1(0)
        ) revert InvalidRegistration();
        core = core_;
        preparedKey = preparedKey_;
        coreCodeHash = coreCodeHash_;
        preparedKeyCodeHash = preparedKeyCodeHash_;
        rawKeyHash = keccak256(key);
    }

    /// @dev Additional refusal floor, NOT a substitute for private KeyGen seed
    /// binding. Require at least half of t1's centered lifts to exceed gamma2.
    function _passesDegeneracyFloor(bytes memory key) private pure returns (bool) {
        uint256 large = 0;
        for (uint256 offset = 32; offset < 1312; offset += 5) {
            uint256 packed = uint8(key[offset]) | (uint256(uint8(key[offset + 1])) << 8)
                | (uint256(uint8(key[offset + 2])) << 16) | (uint256(uint8(key[offset + 3])) << 24)
                | (uint256(uint8(key[offset + 4])) << 32);
            for (uint256 j; j < 4; ++j) {
                uint256 coefficient = (packed >> (10 * j)) & 1023;
                if (coefficient >= 12 && coefficient <= 1011) ++large;
            }
        }
        return large >= 512;
    }

    function verify(bytes calldata key, bytes32 hash, bytes calldata signature) external view returns (bytes4) {
        if (
            key.length != 1312 || signature.length != 2420 || keccak256(key) != rawKeyHash
                || core.codehash != coreCodeHash || preparedKey.codehash != preparedKeyCodeHash
        ) return 0xffffffff;
        try IPreparedMLDSA44(core).verify(preparedKey, abi.encodePacked(hash), signature) returns (bool valid) {
            return valid ? IERC7913SignatureVerifier.verify.selector : bytes4(0xffffffff);
        } catch {
            return 0xffffffff;
        }
    }
}
