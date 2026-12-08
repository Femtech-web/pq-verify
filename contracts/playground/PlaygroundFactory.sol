// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {PQAccount} from "../accounts/PQAccount.sol";
import {ProtectedCounter} from "../examples/ProtectedCounter.sol";

/// @notice Demo only: gives a fresh LMS H5/W4 public key its own standard `PQAccount`
/// (pinned verifier, no ETH allowance) and its own `ProtectedCounter`, so website visitors
/// can try post-quantum authorization with a throwaway key. Not part of the npm package.
/// @dev Both contracts deploy with CREATE2 salted by the key, so each key gets exactly one
/// pair and creating it for someone else's key builds exactly what they would have built.
contract PlaygroundFactory {
    /// LMS_SHA256_M32_H5 with LMOTS_SHA256_N32_W4: the website signer's key type.
    bytes8 private constant KEY_TYPE = bytes8(uint64(5) << 32 | 3);

    address public immutable verifier;
    mapping(bytes32 keyHash => address account) public accountOf;
    mapping(address account => address counter) public counterOf;
    mapping(uint256 day => uint256 count) public createdOnDay;

    event Created(address indexed account, address indexed counter, bytes publicKey);

    error InvalidVerifier();
    error InvalidKey();
    error AlreadyCreated();

    constructor(address verifier_) {
        if (verifier_.code.length == 0) revert InvalidVerifier();
        verifier = verifier_;
    }

    function create(bytes calldata publicKey) external returns (address account, address counter) {
        if (publicKey.length != 56 || bytes8(publicKey[:8]) != KEY_TYPE) revert InvalidKey();
        bytes32 salt = keccak256(publicKey);
        // A CREATE2 collision would burn all forwarded gas; refuse it cheaply instead.
        if (accountOf[salt] != address(0)) revert AlreadyCreated();
        account = address(new PQAccount{salt: salt}(verifier, publicKey, 0));
        counter = address(new ProtectedCounter{salt: salt}(account));
        accountOf[salt] = account;
        counterOf[account] = counter;
        ++createdOnDay[block.timestamp / 1 days];
        emit Created(account, counter, publicKey);
    }
}
