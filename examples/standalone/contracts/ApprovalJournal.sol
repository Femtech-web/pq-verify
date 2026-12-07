// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {ERC7913LMSVerifier} from "pq-verify/contracts/adapters/ERC7913LMSVerifier.sol";
import {IERC7913SignatureVerifier} from "pq-verify/contracts/interfaces/IERC7913SignatureVerifier.sol";

/// @notice A consumer-owned test application. It does not inherit PQAccount.
contract ApprovalJournal {
    error BadNonce();
    error Expired();
    error InvalidAuthorization();
    error InvalidConfiguration();

    address public immutable trustedVerifier;
    bytes public trustedKey;
    uint256 public nonce;
    uint256 public number;

    bytes32 private constant DOMAIN_TYPEHASH = keccak256(
        "EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)"
    );
    bytes32 private constant ACTION_TYPEHASH = keccak256(
        "SetNumber(uint256 number,uint256 nonce,uint256 deadline)"
    );
    event NumberApproved(uint256 indexed actionNonce, uint256 number);

    constructor(address verifier, bytes memory key) {
        if (verifier.code.length == 0 || key.length != 56) revert InvalidConfiguration();
        trustedVerifier = verifier;
        trustedKey = key;
    }

    function digest(uint256 nextNumber, uint256 actionNonce, uint256 deadline) public view returns (bytes32) {
        bytes32 domain = keccak256(abi.encode(
            DOMAIN_TYPEHASH, keccak256("FreshApprovalJournal"), keccak256("1"), block.chainid, address(this)
        ));
        bytes32 instruction = keccak256(abi.encode(ACTION_TYPEHASH, nextNumber, actionNonce, deadline));
        return keccak256(abi.encodePacked(hex"1901", domain, instruction));
    }

    function setNumber(uint256 nextNumber, uint256 actionNonce, uint256 deadline, bytes calldata signature) external {
        if (actionNonce != nonce) revert BadNonce();
        if (block.timestamp > deadline) revert Expired();
        bytes4 magic;
        try IERC7913SignatureVerifier(trustedVerifier).verify{gas: 1_000_000}(
            trustedKey, digest(nextNumber, actionNonce, deadline), signature
        ) returns (bytes4 result) { magic = result; }
        catch { revert InvalidAuthorization(); }
        if (magic != IERC7913SignatureVerifier.verify.selector) revert InvalidAuthorization();
        nonce = actionNonce + 1;
        number = nextNumber;
        emit NumberApproved(actionNonce, nextNumber);
    }
}
