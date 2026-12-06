// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {IERC7913SignatureVerifier} from "../interfaces/IERC7913SignatureVerifier.sol";
import {LMS} from "../crypto/LMS.sol";
import {VerifyStatus} from "../crypto/VerifyStatus.sol";

/// @notice RFC 8554 LMS: 56-byte key; signs the exact 32 hash bytes as the message.
/// @dev Stateless and non-upgradeable. Signing-index safety belongs to the signer.
contract ERC7913LMSVerifier is IERC7913SignatureVerifier {
    function verify(bytes calldata key, bytes32 hash, bytes calldata signature) external view returns (bytes4) {
        return LMS.verify(key, abi.encodePacked(hash), signature) == VerifyStatus.Valid
            ? IERC7913SignatureVerifier.verify.selector
            : bytes4(0xffffffff);
    }

    function check(bytes calldata key, bytes32 hash, bytes calldata signature) external view returns (VerifyStatus) {
        return LMS.verify(key, abi.encodePacked(hash), signature);
    }
}
