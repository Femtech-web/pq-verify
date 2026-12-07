// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {Account} from "@openzeppelin/contracts/account/Account.sol";
import {ERC7821} from "@openzeppelin/contracts/account/extensions/draft-ERC7821.sol";
import {SignerERC7913} from "@openzeppelin/contracts/utils/cryptography/signers/SignerERC7913.sol";
import {EIP712} from "@openzeppelin/contracts/utils/cryptography/EIP712.sol";
import {PackedUserOperation} from "@openzeppelin/contracts/interfaces/draft-IERC4337.sol";

/// @notice Local integration example: real OZ signer/account/batch executor with a direct relayer gateway.
/// @dev No EntryPoint deployment or bundler compatibility is demonstrated by this example.
contract OZLMSAccount is Account, SignerERC7913, ERC7821, EIP712 {
    error InvalidSignerPolicy();
    error BadNonce();
    error BadEpoch();
    error Expired();
    error InvalidAuthorization();
    error OnlySelf();
    error EntryPointDisabled();
    error InsufficientGas();

    address public immutable LMS_VERIFIER;
    uint256 public actionNonce;
    uint256 public signerEpoch;
    bytes32 private constant ACTION_TYPEHASH = keccak256(
        "Execute(bytes32 mode,bytes32 executionDataHash,uint256 callGas,uint256 nonce,uint256 deadline,uint256 signerEpoch,bytes32 signerHash)"
    );
    /// @dev Bound on what the CALL opcode itself spends before forwarding gas (see PQAccount).
    uint256 private constant CALL_OVERHEAD = 50_000;

    event RelayedExecution(uint256 indexed nonce, uint256 indexed signerEpoch, bytes32 executionDataHash);

    constructor(address verifier, bytes memory key)
        EIP712("PQLMSOpenZeppelinAccount", "2")
        SignerERC7913(abi.encodePacked(verifier, key))
    {
        if (verifier.code.length == 0) revert InvalidSignerPolicy();
        LMS_VERIFIER = verifier;
        _setApprovedSigner(abi.encodePacked(verifier, key));
    }

    function authorizationDigest(
        bytes32 mode,
        bytes calldata executionData,
        uint256 callGas,
        uint256 nonce,
        uint256 deadline,
        uint256 epoch
    ) public view returns (bytes32) {
        return _hashTypedDataV4(
            keccak256(
                abi.encode(
                    ACTION_TYPEHASH,
                    mode,
                    keccak256(executionData),
                    callGas,
                    nonce,
                    deadline,
                    epoch,
                    keccak256(signer())
                )
            )
        );
    }

    function executeAuthorized(
        bytes32 mode,
        bytes calldata executionData,
        uint256 callGas,
        uint256 nonce,
        uint256 deadline,
        uint256 epoch,
        bytes calldata signature
    ) external {
        if (nonce != actionNonce) revert BadNonce();
        if (epoch != signerEpoch) revert BadEpoch();
        if (block.timestamp > deadline) revert Expired();
        // The inherited OZ signer calls OZ SignatureChecker using its stored verifier || key.
        if (!_rawSignatureValidation(
                authorizationDigest(mode, executionData, callGas, nonce, deadline, epoch), signature
            )) {
            revert InvalidAuthorization();
        }
        actionNonce = nonce + 1;
        // Use the actual framework executor and its default self-only access policy, with
        // exactly the signed gas so a relayer cannot starve it (as in PQAccount._call).
        _executeWithGas(abi.encodeCall(this.execute, (mode, executionData)), callGas);
        emit RelayedExecution(nonce, epoch, keccak256(executionData));
    }

    /// @notice Rotation is possible only as a signed account self-call through the executor.
    function setSigner(bytes memory nextSigner) external {
        if (msg.sender != address(this)) revert OnlySelf();
        _setApprovedSigner(nextSigner);
        ++signerEpoch;
    }

    /// @dev This example tests the signed direct-relay gateway. Disable the
    /// inherited UserOperation path until it has its own epoch/validation tests.
    function validateUserOp(PackedUserOperation calldata, bytes32, uint256) public pure override returns (uint256) {
        revert EntryPointDisabled();
    }

    function _executeWithGas(bytes memory payload, uint256 callGas) private {
        if (gasleft() < callGas + callGas / 63 + CALL_OVERHEAD) revert InsufficientGas();
        bool success;
        assembly ("memory-safe") {
            success := call(callGas, address(), 0, add(payload, 0x20), mload(payload), 0, 0)
        }
        if (!success) {
            assembly ("memory-safe") {
                let ptr := mload(0x40)
                returndatacopy(ptr, 0, returndatasize())
                revert(ptr, returndatasize())
            }
        }
    }

    function _setApprovedSigner(bytes memory nextSigner) private {
        // This example approves one immutable LMS verifier and its development H10/W4 profile only.
        if (nextSigner.length != 76 || address(bytes20(nextSigner)) != LMS_VERIFIER) revert InvalidSignerPolicy();
        uint64 parameterTypes;
        assembly ("memory-safe") { parameterTypes := shr(192, mload(add(nextSigner, 52))) }
        if (parameterTypes != 0x0000000600000003) revert InvalidSignerPolicy();
        _setSigner(nextSigner);
    }
}
