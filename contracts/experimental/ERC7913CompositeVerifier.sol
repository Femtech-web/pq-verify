// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {IERC7913SignatureVerifier} from "../interfaces/IERC7913SignatureVerifier.sol";

/// @notice Experimental composite ERC-7913 verifier. A digest is accepted only when both a
/// secp256k1 ECDSA signature and an ML-DSA-44 signature over it are valid, so forging requires
/// breaking both schemes: it stays secure while either one holds.
/// @dev Key: ECDSA signer address (20 bytes) || ML-DSA-44 public key (1,312 bytes).
/// Signature: r || s || v (65 bytes) || ML-DSA-44 signature (2,420 bytes).
/// The ML-DSA half is checked by a registered per-key `ERC7913MLDSA44Verifier`, which carries
/// the same registration requirements (see MLDSA.md).
contract ERC7913CompositeVerifier is IERC7913SignatureVerifier {
    IERC7913SignatureVerifier public immutable mldsa;

    uint256 private constant KEY_LENGTH = 20 + 1312;
    uint256 private constant SIGNATURE_LENGTH = 65 + 2420;
    /// @dev secp256k1 order / 2: higher `s` values are malleable twins and are rejected.
    uint256 private constant HALF_ORDER = 0x7fffffffffffffffffffffffffffffff5d576e7357a4501ddfe92f46681b20a0;

    error InvalidVerifier();

    constructor(IERC7913SignatureVerifier mldsa_) {
        if (address(mldsa_).code.length == 0) revert InvalidVerifier();
        mldsa = mldsa_;
    }

    function verify(bytes calldata key, bytes32 hash, bytes calldata signature) external view returns (bytes4) {
        if (key.length != KEY_LENGTH || signature.length != SIGNATURE_LENGTH) return 0xffffffff;
        // The cheap classical check runs first; both must pass either way.
        if (!_validECDSA(address(bytes20(key[:20])), hash, signature[:65])) return 0xffffffff;
        try mldsa.verify(key[20:], hash, signature[65:]) returns (bytes4 result) {
            return result == IERC7913SignatureVerifier.verify.selector ? result : bytes4(0xffffffff);
        } catch {
            return 0xffffffff;
        }
    }

    function _validECDSA(address signer, bytes32 hash, bytes calldata signature) private pure returns (bool) {
        bytes32 r = bytes32(signature[:32]);
        bytes32 s = bytes32(signature[32:64]);
        uint8 v = uint8(signature[64]);
        if (signer == address(0) || uint256(s) > HALF_ORDER || (v != 27 && v != 28)) return false;
        return ecrecover(hash, v, r, s) == signer;
    }
}
