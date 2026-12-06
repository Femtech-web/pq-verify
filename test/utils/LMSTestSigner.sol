// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

/// Test-only LMS signer: LMS_SHA256_M32_H5 with an LM-OTS SHA-256 N32 type
/// chosen at construction. Private values follow RFC 8554 Appendix A, so
/// RFC Test Case 2's published seed must reproduce its published key.
/// The randomizer C is derived from the seed for repeatable tests; a real
/// signer draws it at random. Never use this outside tests.
contract LMSTestSigner {
    uint32 public constant LMS_TYPE = 5;
    uint256 internal constant H = 5;

    uint32 public immutable otsType;
    bytes16 public immutable id;
    bytes32 internal immutable seed;
    uint256 internal immutable w;
    uint256 internal immutable p;
    uint256 internal immutable ls;

    bytes32[64] internal nodes;

    constructor(uint32 otsType_, bytes16 id_, bytes32 seed_) {
        otsType = otsType_;
        id = id_;
        seed = seed_;
        if (otsType_ == 3) (w, p, ls) = (4, 67, 4);
        else if (otsType_ == 4) (w, p, ls) = (8, 34, 0);
        else revert("test signer: W4 or W8 only");
        for (uint32 q = 0; q < 32; ++q) {
            uint32 r = uint32(32 + q);
            nodes[r] = sha256(abi.encodePacked(id, r, uint16(0x8282), _otsPublicKey(q)));
        }
        for (uint32 r = 31; r >= 1; --r) {
            nodes[r] = sha256(abi.encodePacked(id, r, uint16(0x8383), nodes[2 * r], nodes[2 * r + 1]));
        }
    }

    function publicKey() external view returns (bytes memory) {
        return abi.encodePacked(LMS_TYPE, otsType, id, nodes[1]);
    }

    function sign(uint32 q, bytes memory message) external view returns (bytes memory sig) {
        require(q < 32, "test signer: leaves exhausted");
        bytes32 c = sha256(abi.encodePacked("bedrock-test-C", seed, q, message));
        bytes32 digest = sha256(abi.encodePacked(id, q, uint16(0x8181), c, message));
        uint256 checksum = _checksum(digest);
        sig = abi.encodePacked(q, otsType, c);
        for (uint256 i = 0; i < p; ++i) {
            sig = bytes.concat(sig, _chain(q, i, _x(q, i), 0, _coef(digest, checksum, i)));
        }
        sig = bytes.concat(sig, abi.encodePacked(LMS_TYPE));
        uint256 r = 32 + q;
        for (uint256 i = 0; i < H; ++i) {
            sig = bytes.concat(sig, nodes[(r >> i) ^ 1]);
        }
    }

    function _otsPublicKey(uint32 q) internal view returns (bytes32) {
        bytes memory z = abi.encodePacked(id, q, uint16(0x8080));
        uint256 end = (1 << w) - 1;
        for (uint256 i = 0; i < p; ++i) {
            z = bytes.concat(z, _chain(q, i, _x(q, i), 0, end));
        }
        return sha256(z);
    }

    function _x(uint32 q, uint256 i) internal view returns (bytes32) {
        return sha256(abi.encodePacked(id, q, uint16(i), uint8(0xff), seed));
    }

    function _chain(uint32 q, uint256 i, bytes32 tmp, uint256 from, uint256 to) internal view returns (bytes32 out) {
        bytes16 id_ = id;
        assembly ("memory-safe") {
            let buf := mload(0x40)
            mstore(buf, id_)
            mstore(add(buf, 16), shl(200, or(shl(24, q), shl(8, i))))
            mstore(add(buf, 23), tmp)
            for { let j := from } lt(j, to) { j := add(j, 1) } {
                mstore8(add(buf, 22), j)
                if iszero(staticcall(gas(), 0x02, buf, 55, add(buf, 23), 0x20)) { revert(0, 0) }
            }
            out := mload(add(buf, 23))
        }
    }

    function _checksum(bytes32 digest) internal view returns (uint256 sum) {
        uint256 mask = (1 << w) - 1;
        for (uint256 i = 0; i < 256 / w; ++i) {
            sum += mask - ((uint256(digest) >> (256 - (i + 1) * w)) & mask);
        }
        sum <<= ls;
    }

    function _coef(bytes32 digest, uint256 checksum, uint256 i) internal view returns (uint256) {
        uint256 mask = (1 << w) - 1;
        uint256 digits = 256 / w;
        if (i < digits) return (uint256(digest) >> (256 - (i + 1) * w)) & mask;
        return (checksum >> (16 - (i - digits + 1) * w)) & mask;
    }
}
