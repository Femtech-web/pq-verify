// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

/// @notice Small observable state change, restricted to the configured account.
contract ProtectedCounter {
    address public immutable account;
    uint256 public number;
    error Unauthorized();

    constructor(address account_) {
        account = account_;
    }

    function setNumber(uint256 number_) external {
        if (msg.sender != account) revert Unauthorized();
        number = number_;
    }
}
