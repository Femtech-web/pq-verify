// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {SignatureChecker} from "@openzeppelin/contracts/utils/cryptography/SignatureChecker.sol";
import {ERC7913LMSVerifier} from "pq-verify/contracts/adapters/ERC7913LMSVerifier.sol";
import {ERC7913HSSVerifier} from "pq-verify/contracts/adapters/ERC7913HSSVerifier.sol";

/// @dev Test boundary around the actual framework library, not a copied verifier implementation.
contract FrameworkHarness {
    function check(bytes memory signer, bytes32 digest, bytes memory signature) external view returns (bool) {
        return SignatureChecker.isValidSignatureNow(signer, digest, signature);
    }
}

contract FrameworkCounter {
    error Unauthorized();
    address public immutable OWNER;
    uint256 public number;

    constructor(address owner) { OWNER = owner; }

    function setNumber(uint256 value) external {
        if (msg.sender != OWNER) revert Unauthorized();
        number = value;
    }
}

/// @dev Deliberately malformed responses challenge OpenZeppelin's exact-magic boundary.
contract ResponseVerifier {
    uint8 public immutable BEHAVIOR;
    constructor(uint8 behavior) { BEHAVIOR = behavior; }

    function verify(bytes calldata, bytes32, bytes calldata) external view returns (bytes4) {
        uint8 behavior = BEHAVIOR;
        if (behavior == 1) return 0x1626ba7e;
        if (behavior == 2) assembly ("memory-safe") { mstore(0, shl(224, 0x024ad318)) return(0, 4) }
        if (behavior == 3) assembly ("memory-safe") { return(0, 0) }
        if (behavior == 4) revert();
        if (behavior == 5) assembly ("memory-safe") { mstore(0, or(shl(224, 0x024ad318), 1)) return(0, 32) }
        return 0x024ad318;
    }
}
