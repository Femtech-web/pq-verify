// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {Test} from "forge-std/Test.sol";
import {PQAccount} from "../contracts/accounts/PQAccount.sol";

/// Known-answer digests shared with test/sdk/compat.test.ts. The SDK and the contract
/// are separate implementations of the same EIP-712 encoding; both must produce these.
contract AuthorizationDigestTest is Test {
    address internal constant ACCOUNT = address(uint160(0xacc0));
    address internal constant VERIFIER = address(uint160(0x0bee));
    address internal constant TARGET = address(uint160(0xc0de));
    bytes internal constant KEY =
        hex"0000000600000003121212121212121212121212121212121212121212121212121212121212121212121212121212121212121212121212";

    PQAccount internal account;

    function setUp() public {
        vm.chainId(11155111);
        deployCodeTo("ERC7913LMSVerifier.sol:ERC7913LMSVerifier", VERIFIER);
        deployCodeTo("PQAccount.sol:PQAccount", abi.encode(VERIFIER, KEY, uint256(0)), ACCOUNT);
        account = PQAccount(payable(ACCOUNT));
    }

    function test_contractMatchesSdkKnownAnswers() public view {
        assertEq(
            account.authorizationDigest(
                TARGET, 0, abi.encodeWithSignature("setNumber(uint256)", 43), 200_000, 0, 1796576496
            ),
            0xfc65ec97867fe16b6f1ff325fe2a0686afcad7b63871c40a59a64dcc66e215ce
        );
        assertEq(
            account.authorizationDigest(TARGET, type(uint256).max, "", type(uint256).max, 7, 0),
            0x86e0b94214127e0c0bc27a33d07da52f3d3a9e2043b7a02ba0e4e783adf62cf3
        );
    }
}
