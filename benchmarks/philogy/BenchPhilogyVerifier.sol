// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {Lamport} from "./Lamport.sol";
import {IERC7913SignatureVerifier} from "../../contracts/interfaces/IERC7913SignatureVerifier.sol";

/// @notice Benchmark-only ERC-7913 envelope around Philogy's unmodified verifier.
/// @dev Stateless cryptographic check only. Does not implement the required
/// one-time-key rotation policy and must not be used as a reusable account key.
contract BenchPhilogyVerifier is IERC7913SignatureVerifier {
    function verify(bytes calldata key, bytes32 digest, bytes calldata signature) external pure returns (bytes4) {
        if (key.length != 32 || signature.length != 32 * 9 * 32) return bytes4(0xffffffff);
        bytes32[9][32] calldata proof;
        assembly {
            proof := signature.offset
        }
        return Lamport.lamport8BitRecover(digest, proof) == bytes32(key)
            ? IERC7913SignatureVerifier.verify.selector
            : bytes4(0xffffffff);
    }
}
