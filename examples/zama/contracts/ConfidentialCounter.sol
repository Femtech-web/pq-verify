// SPDX-License-Identifier: MIT
pragma solidity ^0.8.27;

import {FHE, euint64, externalEuint64} from "@fhevm/solidity/lib/FHE.sol";
import {ZamaEthereumConfig} from "@fhevm/solidity/config/ZamaConfig.sol";

/// @notice Isolated FHEVM example: PQAccount authorizes an encrypted counter update.
/// @dev Authorization comes from the account; confidentiality still relies on Zama.
contract ConfidentialCounter is ZamaEthereumConfig {
    address public immutable pqAccount;
    address public immutable viewer;
    euint64 private count;
    mapping(bytes32 => bool) public consumedInputs;

    error OnlyPQAccount();
    error InvalidConfiguration();
    error InputAlreadyConsumed();
    event EncryptedCounterUpdated(bytes32 indexed handle);

    constructor(address account_, address viewer_) {
        if (account_.code.length == 0 || viewer_ == address(0))
            revert InvalidConfiguration();
        pqAccount = account_;
        viewer = viewer_;
    }

    function increment(
        externalEuint64 encryptedAmount,
        bytes calldata inputProof
    ) external {
        if (msg.sender != pqAccount) revert OnlyPQAccount();
        bytes32 inputHandle = externalEuint64.unwrap(encryptedAmount);
        if (consumedInputs[inputHandle]) revert InputAlreadyConsumed();
        consumedInputs[inputHandle] = true;
        // msg.sender here is PQAccount, so the input builder must bind that
        // address as its user. Binding the transaction relayer is incorrect.
        euint64 amount = FHE.fromExternal(encryptedAmount, inputProof);
        euint64 current = FHE.isInitialized(count) ? count : FHE.asEuint64(0);
        count = FHE.add(current, amount);
        FHE.allowThis(count);
        FHE.allow(count, viewer);
        emit EncryptedCounterUpdated(euint64.unwrap(count));
    }

    function encryptedCount() external view returns (bytes32) {
        return euint64.unwrap(count);
    }

    function canDecrypt(address user) external view returns (bool) {
        return FHE.isInitialized(count) && FHE.isAllowed(count, user);
    }
}
