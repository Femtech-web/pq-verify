// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {VerifyStatus} from "./VerifyStatus.sol";

/// @title LMS
/// @notice Leighton-Micali signature verification, RFC 8554 Section 5.4.2,
/// for the SHA-256 parameter sets: LMS types 5-9 (M32, H5..H25) and
/// LM-OTS types 1-4 (N32, W1..W8). SHA-256 comes from the 0x02 precompile.
/// @dev Every length, type and leaf index is checked before any hashing.
/// Verification is stateless: it cannot see leaf reuse. Callers that accept
/// these signatures must track used leaves themselves.
library LMS {
    uint256 internal constant PUBLIC_KEY_LENGTH = 56;

    uint256 private constant D_PBLC = 0x8080;
    uint256 private constant D_MESG = 0x8181;
    uint256 private constant D_LEAF = 0x8282;
    uint256 private constant D_INTR = 0x8383;

    /// @return h Merkle tree height, or 0 if the type is not supported.
    function treeHeight(uint256 lmsType) internal pure returns (uint256 h) {
        if (lmsType >= 5 && lmsType <= 9) h = (lmsType - 4) * 5;
    }

    /// @return w Winternitz width, p chain count, ls checksum shift; w is 0 if unsupported.
    function otsParams(uint256 otsType) internal pure returns (uint256 w, uint256 p, uint256 ls) {
        if (otsType == 1) return (1, 265, 7);
        if (otsType == 2) return (2, 133, 6);
        if (otsType == 3) return (4, 67, 4);
        if (otsType == 4) return (8, 34, 0);
    }

    /// @notice Byte length of the LMS signature at the start of `data`, read
    /// from its embedded types; 0 if the types are unsupported or truncated.
    function encodedLength(bytes calldata data) internal pure returns (uint256) {
        if (data.length < 8) return 0;
        (uint256 w, uint256 p,) = otsParams(uint32(bytes4(data[4:8])));
        if (w == 0) return 0;
        uint256 lmsTypeOffset = 40 + 32 * p;
        if (data.length < lmsTypeOffset + 4) return 0;
        uint256 h = treeHeight(uint32(bytes4(data[lmsTypeOffset:lmsTypeOffset + 4])));
        if (h == 0) return 0;
        return lmsTypeOffset + 4 + 32 * h;
    }

    function verify(bytes calldata publicKey, bytes memory message, bytes calldata signature)
        internal
        view
        returns (VerifyStatus)
    {
        (VerifyStatus status, uint256 q, uint256 h, uint256 otsType) = _parse(publicKey, signature);
        if (status != VerifyStatus.Valid) return status;
        bytes32 root = _candidateRoot(publicKey, message, signature, q, h, otsType);
        return root == bytes32(publicKey[24:56]) ? VerifyStatus.Valid : VerifyStatus.RootMismatch;
    }

    /// @dev RFC 8554 Algorithm 6a steps 1-2 and the length checks of 6a step 2.
    function _parse(bytes calldata publicKey, bytes calldata signature)
        private
        pure
        returns (VerifyStatus, uint256 q, uint256 h, uint256 otsType)
    {
        if (publicKey.length != PUBLIC_KEY_LENGTH) return (VerifyStatus.PublicKeyLength, 0, 0, 0);
        uint256 lmsType = uint32(bytes4(publicKey[0:4]));
        otsType = uint32(bytes4(publicKey[4:8]));
        h = treeHeight(lmsType);
        if (h == 0) return (VerifyStatus.UnsupportedLmsType, 0, 0, 0);
        (uint256 w, uint256 p,) = otsParams(otsType);
        if (w == 0) return (VerifyStatus.UnsupportedOtsType, 0, 0, 0);

        if (signature.length < 8) return (VerifyStatus.SignatureLength, 0, 0, 0);
        if (uint32(bytes4(signature[4:8])) != otsType) return (VerifyStatus.OtsTypeMismatch, 0, 0, 0);
        uint256 lmsTypeOffset = 40 + 32 * p;
        if (signature.length < lmsTypeOffset + 4) return (VerifyStatus.SignatureLength, 0, 0, 0);
        if (uint32(bytes4(signature[lmsTypeOffset:lmsTypeOffset + 4])) != lmsType) {
            return (VerifyStatus.LmsTypeMismatch, 0, 0, 0);
        }
        q = uint32(bytes4(signature[0:4]));
        if (q >> h != 0) return (VerifyStatus.LeafOutOfRange, 0, 0, 0);
        if (signature.length != lmsTypeOffset + 4 + 32 * h) return (VerifyStatus.SignatureLength, 0, 0, 0);
        return (VerifyStatus.Valid, q, h, otsType);
    }

    function _candidateRoot(
        bytes calldata publicKey,
        bytes memory message,
        bytes calldata signature,
        uint256 q,
        uint256 h,
        uint256 otsType
    ) private view returns (bytes32) {
        (uint256 w, uint256 p, uint256 ls) = otsParams(otsType);
        (uint256 buf, bytes32 digest) = _messageDigest(publicKey, message, signature, q);
        uint256 y = _offset(signature) + 40;
        bytes32 kc = _otsPublicKey(buf, digest, y, q, w, p, ls);
        return _merkleRoot(buf, kc, y + 32 * p + 4, q, h);
    }

    /// @notice Leaf index of a signature that has already passed verify().
    function leafIndex(bytes calldata signature) internal pure returns (uint32) {
        return uint32(bytes4(signature[0:4]));
    }

    function _offset(bytes calldata data) private pure returns (uint256 offset) {
        assembly {
            offset := data.offset
        }
    }

    // RFC 8554 Algorithms 4b and 6a, split in three steps. They share one
    // scratch buffer past the free pointer whose first 16 bytes stay I.
    // Input lengths have been checked by verify().

    /// @dev Q = H(I || u32 q || D_MESG || C || message).
    function _messageDigest(bytes calldata publicKey, bytes memory message, bytes calldata signature, uint256 q)
        private
        view
        returns (uint256 buf, bytes32 digest)
    {
        assembly ("memory-safe") {
            buf := mload(0x40)
            mstore(buf, calldataload(add(publicKey.offset, 8)))
            mstore(add(buf, 16), shl(208, or(shl(16, q), D_MESG)))
            calldatacopy(add(buf, 22), add(signature.offset, 8), 32)
            let len := mload(message)
            mcopy(add(buf, 54), add(message, 32), len)
            if iszero(staticcall(gas(), 0x02, buf, add(54, len), 0x00, 0x20)) { revert(0, 0) }
            digest := mload(0x00)
        }
    }

    /// @dev Runs each Winternitz chain from its coefficient to the end, hashing
    /// I || u32 q || u16 i || u8 j || tmp in place (55 bytes at buf), and
    /// returns Kc = H(I || u32 q || D_PBLC || z[0] .. z[p-1]) built at buf + 64.
    function _otsPublicKey(uint256 buf, bytes32 digest, uint256 y, uint256 q, uint256 w, uint256 p, uint256 ls)
        private
        view
        returns (bytes32 kc)
    {
        assembly ("memory-safe") {
            mstore(add(buf, 64), mload(buf))
            mstore(add(buf, 80), shl(208, or(shl(16, q), D_PBLC)))
            let mask := sub(shl(w, 1), 1)
            // Sum of (2^w - 1 - coef) over the digest; becomes the shifted checksum.
            let sum := 0
            for { let i := 0 } lt(i, p) { i := add(i, 1) } {
                let a
                switch lt(i, div(256, w))
                case 1 {
                    a := and(shr(sub(256, mul(add(i, 1), w)), digest), mask)
                    sum := add(sum, sub(mask, a))
                }
                default {
                    if eq(i, div(256, w)) { sum := shl(ls, sum) }
                    a := and(shr(sub(16, mul(add(sub(i, div(256, w)), 1), w)), sum), mask)
                }
                mstore(add(buf, 16), shl(200, or(shl(24, q), shl(8, i))))
                calldatacopy(add(buf, 23), add(y, mul(i, 32)), 32)
                for { let j := a } lt(j, mask) { j := add(j, 1) } {
                    mstore8(add(buf, 22), j)
                    if iszero(staticcall(gas(), 0x02, buf, 55, add(buf, 23), 0x20)) { revert(0, 0) }
                }
                mstore(add(buf, add(86, mul(i, 32))), mload(add(buf, 23)))
            }
            if iszero(staticcall(gas(), 0x02, add(buf, 64), add(22, mul(p, 32)), 0x00, 0x20)) {
                revert(0, 0)
            }
            kc := mload(0x00)
        }
    }

    /// @dev Climbs from leaf 2^h + q to the root with the authentication path.
    function _merkleRoot(uint256 buf, bytes32 kc, uint256 path, uint256 q, uint256 h)
        private
        view
        returns (bytes32 root)
    {
        assembly ("memory-safe") {
            let node := add(shl(h, 1), q)
            mstore(add(buf, 16), shl(208, or(shl(16, node), D_LEAF)))
            mstore(add(buf, 22), kc)
            if iszero(staticcall(gas(), 0x02, buf, 54, 0x00, 0x20)) { revert(0, 0) }
            for { let i := 0 } lt(i, h) { i := add(i, 1) } {
                let sibling := calldataload(add(path, mul(i, 32)))
                let tmp := mload(0x00)
                let odd := and(node, 1)
                node := shr(1, node)
                mstore(add(buf, 16), shl(208, or(shl(16, node), D_INTR)))
                switch odd
                case 0 {
                    mstore(add(buf, 22), tmp)
                    mstore(add(buf, 54), sibling)
                }
                default {
                    mstore(add(buf, 22), sibling)
                    mstore(add(buf, 54), tmp)
                }
                if iszero(staticcall(gas(), 0x02, buf, 86, 0x00, 0x20)) { revert(0, 0) }
            }
            root := mload(0x00)
        }
    }
}
