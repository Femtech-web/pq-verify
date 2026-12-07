// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

/// @dev Disposable local fault target. Never deployed by the live demo.
contract LifecycleTarget {
    address public immutable account;
    address public immutable operator;
    uint256 public number;
    bool public failing = true;

    constructor(address account_, address operator_) {
        account = account_;
        operator = operator_;
    }

    function setNumber(uint256 value) external {
        require(msg.sender == account, "account only");
        number = value;
        require(!failing, "injected downstream failure");
    }

    function recover() external {
        require(msg.sender == operator, "operator only");
        failing = false;
    }
}
