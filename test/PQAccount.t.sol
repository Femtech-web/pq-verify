// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {Test} from "forge-std/Test.sol";
import {PQAccount} from "../contracts/accounts/PQAccount.sol";
import {ERC7913LMSVerifier} from "../contracts/adapters/ERC7913LMSVerifier.sol";
import {ProtectedCounter} from "../contracts/examples/ProtectedCounter.sol";
import {LMSTestSigner} from "./utils/LMSTestSigner.sol";

// Gas each test instruction commits to its target call.
uint256 constant GAS = 200_000;

contract FailingTarget {
    function fail() external pure {
        revert("deliberate failure");
    }
}

contract ReentrantTarget {
    PQAccount private account;

    constructor(PQAccount account_) {
        account = account_;
    }

    function attack() external {
        account.execute(address(this), 0, "", GAS, account.nonce(), type(uint256).max, "");
    }
}

contract PQAccountTest is Test {
    ERC7913LMSVerifier internal verifier;
    LMSTestSigner internal signer;
    PQAccount internal account;
    ProtectedCounter internal counter;
    uint256 internal deadline;
    bytes internal data;

    function setUp() public {
        vm.chainId(11155111);
        vm.warp(100);
        signer = new LMSTestSigner(3, bytes16(uint128(123)), bytes32(uint256(456)));
        verifier = new ERC7913LMSVerifier();
        account = new PQAccount(address(verifier), signer.publicKey(), 1 ether);
        counter = new ProtectedCounter(address(account));
        deadline = 200;
        data = abi.encodeCall(counter.setNumber, (42));
        vm.deal(address(account), 2 ether);
    }

    function signature(address target, uint256 value, bytes memory callData, uint256 n, uint256 until)
        internal
        view
        returns (bytes memory)
    {
        return signer.sign(
            uint32(n), abi.encodePacked(account.authorizationDigest(target, value, callData, GAS, n, until))
        );
    }

    function test_validAuthorizationChangesStateThroughUntrustedRelayer() public {
        bytes memory sig = signature(address(counter), 0, data, 0, deadline);
        vm.prank(address(0xBAD));
        account.execute(address(counter), 0, data, GAS, 0, deadline, sig);
        assertEq(counter.number(), 42);
        assertEq(account.nonce(), 1);
    }

    function test_directCounterCallRejected() public {
        vm.expectRevert(ProtectedCounter.Unauthorized.selector);
        counter.setNumber(42);
    }

    function test_replayRejected() public {
        bytes memory sig = signature(address(counter), 0, data, 0, deadline);
        account.execute(address(counter), 0, data, GAS, 0, deadline, sig);
        vm.expectRevert(PQAccount.InvalidNonce.selector);
        account.execute(address(counter), 0, data, GAS, 0, deadline, sig);
    }

    function test_modifiedCalldataRejected() public {
        bytes memory sig = signature(address(counter), 0, data, 0, deadline);
        vm.expectRevert(PQAccount.InvalidSignature.selector);
        account.execute(address(counter), 0, abi.encodeCall(counter.setNumber, (43)), GAS, 0, deadline, sig);
    }

    function test_modifiedTargetRejected() public {
        bytes memory sig = signature(address(counter), 0, data, 0, deadline);
        vm.expectRevert(PQAccount.InvalidSignature.selector);
        account.execute(address(0xBEEF), 0, data, GAS, 0, deadline, sig);
    }

    function test_modifiedValueRejected() public {
        bytes memory sig = signature(address(counter), 0, data, 0, deadline);
        vm.expectRevert(PQAccount.InvalidSignature.selector);
        account.execute(address(counter), 1, data, GAS, 0, deadline, sig);
    }

    function test_modifiedDeadlineRejected() public {
        bytes memory sig = signature(address(counter), 0, data, 0, deadline);
        vm.expectRevert(PQAccount.InvalidSignature.selector);
        account.execute(address(counter), 0, data, GAS, 0, deadline + 1, sig);
    }

    function test_wrongChainRejected() public {
        bytes memory sig = signature(address(counter), 0, data, 0, deadline);
        vm.chainId(1);
        vm.expectRevert(PQAccount.InvalidSignature.selector);
        account.execute(address(counter), 0, data, GAS, 0, deadline, sig);
    }

    function test_wrongAccountRejected() public {
        bytes memory sig = signature(address(counter), 0, data, 0, deadline);
        PQAccount other = new PQAccount(address(verifier), signer.publicKey(), 1 ether);
        vm.expectRevert(PQAccount.InvalidSignature.selector);
        other.execute(address(counter), 0, data, GAS, 0, deadline, sig);
    }

    function test_wrongKeyRejected() public {
        bytes memory key = signer.publicKey();
        key[55] ^= 0x01;
        PQAccount other = new PQAccount(address(verifier), key, 1 ether);
        bytes memory sig =
            signer.sign(0, abi.encodePacked(other.authorizationDigest(address(counter), 0, data, GAS, 0, deadline)));
        vm.expectRevert(PQAccount.InvalidSignature.selector);
        other.execute(address(counter), 0, data, GAS, 0, deadline, sig);
    }

    function test_expiredRejected() public {
        bytes memory sig = signature(address(counter), 0, data, 0, deadline);
        vm.warp(deadline + 1);
        vm.expectRevert(PQAccount.Expired.selector);
        account.execute(address(counter), 0, data, GAS, 0, deadline, sig);
    }

    function test_deadlineBoundaryAccepted() public {
        bytes memory sig = signature(address(counter), 0, data, 0, deadline);
        vm.warp(deadline);
        account.execute(address(counter), 0, data, GAS, 0, deadline, sig);
        assertEq(counter.number(), 42);
    }

    function test_valueLimitAndRecipientBinding() public {
        address recipient = address(0xCAFE);
        bytes memory sig = signature(recipient, 1 ether, "", 0, deadline);
        vm.expectRevert(PQAccount.InvalidSignature.selector);
        account.execute(address(0xD00D), 1 ether, "", GAS, 0, deadline, sig);
        account.execute(recipient, 1 ether, "", GAS, 0, deadline, sig);
        assertEq(recipient.balance, 1 ether);
        vm.expectRevert(PQAccount.ValueLimit.selector);
        account.execute(recipient, 1 ether + 1, "", GAS, 1, deadline, "");
    }

    function test_failedDownstreamExecutionDoesNotConsumeNonce() public {
        FailingTarget target = new FailingTarget();
        bytes memory callData = abi.encodeCall(target.fail, ());
        bytes memory sig = signature(address(target), 0, callData, 0, deadline);
        vm.expectRevert(
            abi.encodeWithSelector(
                PQAccount.ExecutionFailed.selector, abi.encodeWithSignature("Error(string)", "deliberate failure")
            )
        );
        account.execute(address(target), 0, callData, GAS, 0, deadline, sig);
        assertEq(account.nonce(), 0);
        assertEq(counter.number(), 0);
    }

    function test_reentrancyRejectedAndRollsBack() public {
        ReentrantTarget target = new ReentrantTarget(account);
        bytes memory callData = abi.encodeCall(target.attack, ());
        bytes memory sig = signature(address(target), 0, callData, 0, deadline);
        vm.expectRevert(
            abi.encodeWithSelector(
                PQAccount.ExecutionFailed.selector, abi.encodeWithSelector(PQAccount.ReentrantExecution.selector)
            )
        );
        account.execute(address(target), 0, callData, GAS, 0, deadline, sig);
        assertEq(account.nonce(), 0);
    }

    function test_verifierSubstitutionRequiresOldSignerAuthorization() public {
        vm.expectRevert(PQAccount.OnlySelf.selector);
        account.rotateSigner(address(verifier), hex"abcd");
        bytes memory replacement = signer.publicKey();
        replacement[55] ^= 0x01;
        bytes memory rotateData = abi.encodeCall(account.rotateSigner, (address(verifier), replacement));
        bytes memory sig = signature(address(account), 0, rotateData, 0, deadline);
        // Changing even the proposed replacement invalidates the old authorization.
        vm.expectRevert(PQAccount.InvalidSignature.selector);
        account.execute(
            address(account),
            0,
            abi.encodeCall(account.rotateSigner, (address(verifier), hex"abcd")),
            GAS,
            0,
            deadline,
            sig
        );
        account.execute(address(account), 0, rotateData, GAS, 0, deadline, sig);
        assertEq(account.publicKey(), replacement);
        assertEq(account.nonce(), 1);
        // A signature prepared under the previous signer cannot execute after rotation.
        bytes memory oldSig =
            signer.sign(1, abi.encodePacked(account.authorizationDigest(address(counter), 0, data, GAS, 1, deadline)));
        vm.expectRevert(PQAccount.InvalidSignature.selector);
        account.execute(address(counter), 0, data, GAS, 1, deadline, oldSig);
    }

    function test_invalidInitialSignerRejected() public {
        bytes memory initialKey = signer.publicKey();
        vm.expectRevert(PQAccount.InvalidSigner.selector);
        new PQAccount(address(0), initialKey, 0);
        vm.expectRevert(PQAccount.InvalidSigner.selector);
        new PQAccount(address(verifier), "", 0);
    }

    function test_rotationAwayAndBackDoesNotRevivePresignedInstruction() public {
        bytes memory stale = signature(address(counter), 0, data, 2, deadline);
        PermissiveVerifier replacement = new PermissiveVerifier();
        bytes memory away = abi.encodeCall(account.rotateSigner, (address(replacement), hex"01"));
        bytes memory sig = signature(address(account), 0, away, 0, deadline);
        account.execute(address(account), 0, away, GAS, 0, deadline, sig);
        bytes memory back = abi.encodeCall(account.rotateSigner, (address(verifier), signer.publicKey()));
        account.execute(address(account), 0, back, GAS, 1, deadline, "");
        assertEq(account.signerEpoch(), 3);
        assertEq(account.nonce(), 2);
        vm.expectRevert(PQAccount.InvalidSignature.selector);
        account.execute(address(counter), 0, data, GAS, 2, deadline, stale);
    }

    /// Negative control: intentionally broken verifier grants control to anyone.
    /// Verifier approval is a trust decision; the account cannot prove its algorithm.
    function test_negativeControlPermissiveVerifierWouldAuthorizeForgery() public {
        PermissiveVerifier bad = new PermissiveVerifier();
        PQAccount unsafeAccount = new PQAccount(address(bad), hex"01", 0);
        ProtectedCounter unsafeCounter = new ProtectedCounter(address(unsafeAccount));
        unsafeAccount.execute(
            address(unsafeCounter), 0, abi.encodeCall(unsafeCounter.setNumber, (99)), GAS, 0, deadline, ""
        );
        assertEq(unsafeCounter.number(), 99);
    }
}

contract PermissiveVerifier {
    function verify(bytes calldata, bytes32, bytes calldata) external pure returns (bytes4) {
        return 0x024ad318;
    }
}
