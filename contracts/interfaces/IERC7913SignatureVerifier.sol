// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

/// @notice ERC-7913: verifier for keys that have no Ethereum address.
/// Returns this function's selector when the signature is valid.
interface IERC7913SignatureVerifier {
    function verify(bytes calldata key, bytes32 hash, bytes calldata signature) external view returns (bytes4);
}
