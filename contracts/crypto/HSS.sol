// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {LMS} from "./LMS.sol";
import {VerifyStatus} from "./VerifyStatus.sol";

/// @title HSS
/// @notice Hierarchical signature verification over LMS, RFC 8554 Section 6.3.
/// Public key: u32 L || LMS public key. Signature: u32 Nspk || (LMS signature
/// || child LMS public key) * Nspk || LMS signature.
library HSS {
    uint256 internal constant MAX_LEVELS = 8;
    uint256 internal constant PUBLIC_KEY_LENGTH = 4 + LMS.PUBLIC_KEY_LENGTH;

    function verify(bytes calldata publicKey, bytes memory message, bytes calldata signature)
        internal
        view
        returns (VerifyStatus)
    {
        if (publicKey.length != PUBLIC_KEY_LENGTH) return VerifyStatus.PublicKeyLength;
        uint256 levels = uint32(bytes4(publicKey[0:4]));
        if (levels == 0 || levels > MAX_LEVELS) return VerifyStatus.UnsupportedLevels;
        if (signature.length < 4) return VerifyStatus.SignatureLength;
        if (uint256(uint32(bytes4(signature[0:4]))) + 1 != levels) return VerifyStatus.LevelMismatch;

        bytes calldata key = publicKey[4:];
        uint256 offset = 4;
        for (uint256 i = 1; i < levels; ++i) {
            bytes calldata rest = signature[offset:];
            uint256 sigLen = LMS.encodedLength(rest);
            if (sigLen == 0 || rest.length < sigLen + LMS.PUBLIC_KEY_LENGTH) return VerifyStatus.SignatureLength;
            bytes calldata child = rest[sigLen:sigLen + LMS.PUBLIC_KEY_LENGTH];
            VerifyStatus status = LMS.verify(key, child, rest[:sigLen]);
            if (status != VerifyStatus.Valid) return status;
            key = child;
            offset += sigLen + LMS.PUBLIC_KEY_LENGTH;
        }
        return LMS.verify(key, message, signature[offset:]);
    }
}
