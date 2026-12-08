// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {Test, Vm} from "forge-std/Test.sol";
import {PQAccount} from "../contracts/accounts/PQAccount.sol";
import {ERC7913LMSVerifier} from "../contracts/adapters/ERC7913LMSVerifier.sol";
import {ProtectedCounter} from "../contracts/examples/ProtectedCounter.sol";
import {PlaygroundFactory} from "../contracts/playground/PlaygroundFactory.sol";
import {LMSTestSigner} from "./utils/LMSTestSigner.sol";

contract PlaygroundFactoryTest is Test {
    uint256 private constant GAS = 200_000;

    ERC7913LMSVerifier private verifier;
    PlaygroundFactory private factory;
    LMSTestSigner private signer;

    function setUp() public {
        vm.warp(1 days * 20_000 + 100);
        verifier = new ERC7913LMSVerifier();
        factory = new PlaygroundFactory(address(verifier));
        signer = new LMSTestSigner(3, bytes16(uint128(7)), bytes32(uint256(8)));
    }

    function _create(LMSTestSigner key) private returns (PQAccount account, ProtectedCounter counter) {
        vm.prank(address(0xF00D)); // any caller, e.g. a sponsoring relayer
        (address a, address c) = factory.create(key.publicKey());
        return (PQAccount(payable(a)), ProtectedCounter(c));
    }

    function _sign(LMSTestSigner key, PQAccount account, bytes memory data, uint32 leaf)
        private
        view
        returns (bytes memory)
    {
        address target = factory.counterOf(address(account));
        bytes32 digest = account.authorizationDigest(target, 0, data, GAS, account.nonce(), block.timestamp);
        return key.sign(leaf, abi.encodePacked(digest));
    }

    function test_createsAStandardAccountAndCounterForTheKey() public {
        vm.recordLogs();
        (PQAccount account, ProtectedCounter counter) = _create(signer);
        assertEq(account.verifier(), address(verifier));
        assertEq(account.publicKey(), signer.publicKey());
        assertEq(account.maxValue(), 0);
        assertEq(account.nonce(), 0);
        assertEq(counter.account(), address(account));
        assertEq(counter.number(), 0);
        assertEq(factory.accountOf(keccak256(signer.publicKey())), address(account));
        assertEq(factory.counterOf(address(account)), address(counter));
        assertEq(factory.createdOnDay(block.timestamp / 1 days), 1);
        Vm.Log[] memory logs = vm.getRecordedLogs();
        Vm.Log memory created = logs[logs.length - 1];
        assertEq(created.topics[0], PlaygroundFactory.Created.selector);
        assertEq(address(uint160(uint256(created.topics[1]))), address(account));
        assertEq(address(uint160(uint256(created.topics[2]))), address(counter));
        assertEq(abi.decode(created.data, (bytes)), signer.publicKey());
        assertEq(address(account).codehash, address(new PQAccount(address(verifier), signer.publicKey(), 0)).codehash);
    }

    function test_aKeyGetsExactlyOneAccount() public {
        _create(signer);
        bytes memory key = signer.publicKey();
        vm.expectRevert(PlaygroundFactory.AlreadyCreated.selector);
        factory.create{gas: 1_000_000}(key);
    }

    function test_onlyTheWebsiteKeyTypeIsAccepted() public {
        bytes memory key = signer.publicKey();
        vm.expectRevert(PlaygroundFactory.InvalidKey.selector);
        factory.create(bytes.concat(key, hex"00"));
        vm.expectRevert(PlaygroundFactory.InvalidKey.selector);
        factory.create(new bytes(56));
        bytes memory w8 = new LMSTestSigner(4, bytes16(uint128(7)), bytes32(uint256(8))).publicKey();
        vm.expectRevert(PlaygroundFactory.InvalidKey.selector);
        factory.create(w8);
        key[3] = 0x06; // LMS H10
        vm.expectRevert(PlaygroundFactory.InvalidKey.selector);
        factory.create(key);
    }

    function test_constructorRequiresADeployedVerifier() public {
        vm.expectRevert(PlaygroundFactory.InvalidVerifier.selector);
        new PlaygroundFactory(address(0xBEEF));
    }

    function test_theKeyAuthorizesIncrementsAndRefusesReplaysAndChanges() public {
        (PQAccount account, ProtectedCounter counter) = _create(signer);
        bytes memory data = abi.encodeCall(counter.setNumber, (1));
        bytes memory sig = _sign(signer, account, data, 0);
        uint256 until = block.timestamp;
        vm.prank(address(0xBAD));
        account.execute(address(counter), 0, data, GAS, 0, until, sig);
        assertEq(counter.number(), 1);

        vm.expectRevert(PQAccount.InvalidNonce.selector);
        account.execute(address(counter), 0, data, GAS, 0, until, sig);

        bytes memory next = abi.encodeCall(counter.setNumber, (2));
        bytes memory nextSig = _sign(signer, account, next, 1);
        vm.expectRevert(PQAccount.InvalidSignature.selector);
        account.execute(address(counter), 0, abi.encodeCall(counter.setNumber, (999)), GAS, 1, until, nextSig);
        account.execute(address(counter), 0, next, GAS, 1, until, nextSig);
        assertEq(counter.number(), 2);
    }

    function test_visitorsCannotControlEachOther() public {
        LMSTestSigner other = new LMSTestSigner(3, bytes16(uint128(9)), bytes32(uint256(10)));
        (PQAccount mine, ProtectedCounter myCounter) = _create(signer);
        (PQAccount theirs,) = _create(other);
        assertTrue(address(mine) != address(theirs));
        bytes memory data = abi.encodeCall(myCounter.setNumber, (5));
        bytes memory forged = _sign(other, mine, data, 0);
        vm.expectRevert(PQAccount.InvalidSignature.selector);
        mine.execute(address(myCounter), 0, data, GAS, 0, block.timestamp, forged);
        vm.prank(address(theirs));
        vm.expectRevert(ProtectedCounter.Unauthorized.selector);
        myCounter.setNumber(5);
    }

    function test_countsCreationsPerDay() public {
        _create(signer);
        vm.warp(block.timestamp + 1 days);
        _create(new LMSTestSigner(3, bytes16(uint128(11)), bytes32(uint256(12))));
        uint256 today = block.timestamp / 1 days;
        assertEq(factory.createdOnDay(today - 1), 1);
        assertEq(factory.createdOnDay(today), 1);
    }

    /// Creating an account for someone else's key can only build the account they would have
    /// built: same address, same key, pinned verifier, no ETH allowance, and they control it.
    function test_frontRunningBuildsTheVictimsOwnAccount() public {
        vm.prank(address(0xA77AC4));
        (address account, address counter) = factory.create(signer.publicKey());
        PQAccount victimAccount = PQAccount(payable(account));
        assertEq(victimAccount.publicKey(), signer.publicKey());
        assertEq(victimAccount.verifier(), address(verifier));
        assertEq(victimAccount.maxValue(), 0);
        bytes memory key = signer.publicKey();
        vm.expectRevert(PlaygroundFactory.AlreadyCreated.selector);
        factory.create(key);
        bytes memory data = abi.encodeCall(ProtectedCounter.setNumber, (1));
        victimAccount.execute(counter, 0, data, GAS, 0, block.timestamp, _sign(signer, victimAccount, data, 0));
        assertEq(ProtectedCounter(counter).number(), 1);
    }

    /// For any well-formed key, the account holds exactly that key and the factory's records agree.
    function testFuzz_accountAlwaysHoldsTheKeyItWasCreatedFor(bytes16 id, bytes32 root) public {
        bytes memory key = abi.encodePacked(uint32(5), uint32(3), id, root);
        (address account, address counter) = factory.create(key);
        assertEq(PQAccount(payable(account)).publicKey(), key);
        assertEq(PQAccount(payable(account)).verifier(), address(verifier));
        assertEq(PQAccount(payable(account)).maxValue(), 0);
        assertEq(ProtectedCounter(counter).account(), account);
        assertEq(factory.accountOf(keccak256(key)), account);
        assertEq(factory.counterOf(account), counter);
    }
}
