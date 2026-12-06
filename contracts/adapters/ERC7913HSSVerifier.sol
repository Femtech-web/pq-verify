// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {IERC7913SignatureVerifier} from "../interfaces/IERC7913SignatureVerifier.sol";
import {HSS} from "../crypto/HSS.sol";
import {VerifyStatus} from "../crypto/VerifyStatus.sol";

/// @notice RFC 8554 HSS: 60-byte key, 1..8 levels. The message is the 32 hash bytes.
contract ERC7913HSSVerifier is IERC7913SignatureVerifier {
    function verify(bytes calldata key, bytes32 hash, bytes calldata signature) external view returns (bytes4) {
        return HSS.verify(key, abi.encodePacked(hash), signature) == VerifyStatus.Valid
            ? IERC7913SignatureVerifier.verify.selector
            : bytes4(0xffffffff);
    }

    function check(bytes calldata key, bytes32 hash, bytes calldata signature) external view returns (VerifyStatus) {
        return HSS.verify(key, abi.encodePacked(hash), signature);
    }
}
