// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {Test} from "forge-std/Test.sol";
import {PQAccount} from "../contracts/accounts/PQAccount.sol";
import {ERC7913LMSVerifier} from "../contracts/adapters/ERC7913LMSVerifier.sol";
import {PQAccountV1} from "./controls/PQAccountV1.sol";
import {LMSTestSigner} from "./utils/LMSTestSigner.sol";

/// Writes `slots` fresh storage slots: a fixed amount of real work (~22k gas per slot).
contract Work {
    uint256 private cursor;
    mapping(uint256 => uint256) private data;

    function run(uint256 slots) external {
        uint256 start = cursor;
        for (uint256 i = start; i < start + slots; ++i) {
            data[i] = i + 1;
        }
        cursor = start + slots;
    }
}

/// A target that catches its downstream failure instead of reverting. This is the
/// shape the attack needs: the call "succeeds" even when the work was starved. After a
/// starved inner call only ~1/64 of the target's gas is left, so the counters start at 1
/// to keep the catch path cheap (a nonzero-to-nonzero write), as a real griefable target
/// would need.
contract CatchingTarget {
    Work public immutable work;
    uint256 private completions = 1;
    uint256 private catches = 1;
    bool public refuseWork;

    constructor(Work work_) {
        work = work_;
    }

    function completed() external view returns (bool) {
        return completions > 1;
    }

    function caught() external view returns (bool) {
        return catches > 1;
    }

    function setRefuseWork(bool refuse) external {
        refuseWork = refuse;
    }

    function act(uint256 slots) external {
        if (refuseWork) {
            try this.alwaysFails() {}
            catch {
                ++catches;
            }
            return;
        }
        try work.run(slots) {
            ++completions;
        } catch {
            ++catches;
        }
    }

    function alwaysFails() external pure {
        revert("downstream refused");
    }
}

/// Reverts until it is switched on, to show a genuinely failed instruction is not consumed.
contract SwitchTarget {
    bool public open;
    uint256 public hits;

    function setOpen(bool open_) external {
        open = open_;
    }

    function hit() external {
        require(open, "closed");
        ++hits;
    }
}

/// Gas griefing: an untrusted relayer must not be able to make the account consume a
/// signed instruction while the target received less gas than the signer committed.
contract GasGriefingTest is Test {
    // The work needs ~0.9M gas; the signer commits 1.1M to the target call.
    uint256 internal constant SLOTS = 40;
    uint256 internal constant CALL_GAS = 1_100_000;
    uint256 internal constant SWEEP_FROM = 900_000;
    uint256 internal constant SWEEP_TO = 1_500_000;
    uint256 internal constant SWEEP_STEP = 3_000;

    LMSTestSigner internal signer;
    ERC7913LMSVerifier internal verifier;
    PQAccount internal account;
    PQAccountV1 internal accountV1;
    CatchingTarget internal target;
    CatchingTarget internal targetV1;
    uint256 internal deadline;

    function setUp() public {
        vm.chainId(11155111);
        vm.warp(100);
        deadline = 1000;
        signer = new LMSTestSigner(3, bytes16(uint128(77)), bytes32(uint256(78)));
        verifier = new ERC7913LMSVerifier();
        account = new PQAccount(address(verifier), signer.publicKey(), 0);
        accountV1 = new PQAccountV1(address(verifier), signer.publicKey(), 0);
        target = new CatchingTarget(new Work());
        targetV1 = new CatchingTarget(new Work());
    }

    function _data() internal pure returns (bytes memory) {
        return abi.encodeCall(CatchingTarget.act, (SLOTS));
    }

    function _sign(address to, bytes memory data, uint256 callGas, uint32 leaf) internal view returns (bytes memory) {
        bytes32 digest = account.authorizationDigest(to, 0, data, callGas, account.nonce(), deadline);
        return signer.sign(leaf, abi.encodePacked(digest));
    }

    function _signV1(address to, bytes memory data, uint32 leaf) internal view returns (bytes memory) {
        bytes32 digest = accountV1.authorizationDigest(to, 0, data, accountV1.nonce(), deadline);
        return signer.sign(leaf, abi.encodePacked(digest));
    }

    // --- The relayer sweep ---------------------------------------------------

    /// Tries every relayer gas limit in a range. At each one the instruction may only be
    /// consumed if the work completed. Counts the outcomes to show which mechanism acted.
    function test_relayerCannotConsumeInstructionWhileStarvingTheTarget() public {
        bytes memory data = _data();
        bytes memory sig = _sign(address(target), data, CALL_GAS, 0);
        uint256 insufficientGas;
        uint256 completed;
        for (uint256 gasLimit = SWEEP_FROM; gasLimit <= SWEEP_TO; gasLimit += SWEEP_STEP) {
            uint256 snapshot = vm.snapshotState();
            try account.execute{gas: gasLimit}(address(target), 0, data, CALL_GAS, 0, deadline, sig) {
                assertEq(account.nonce(), 1);
                assertTrue(target.completed(), "instruction consumed but work starved");
                ++completed;
            } catch (bytes memory reason) {
                assertEq(account.nonce(), 0, "a reverted relay consumed the instruction");
                if (bytes4(reason) == PQAccount.InsufficientGas.selector) ++insufficientGas;
            }
            vm.revertToState(snapshot);
        }
        emit log_named_uint("gas limits tried", (SWEEP_TO - SWEEP_FROM) / SWEEP_STEP + 1);
        emit log_named_uint("refused with InsufficientGas", insufficientGas);
        emit log_named_uint("completed the work", completed);
        assertGt(insufficientGas, 0, "the pre-call check never fired");
        assertGt(completed, 0, "no gas limit was enough to complete");
    }

    /// Negative control: the same sweep against the pre-fix account reproduces the exploit.
    function test_negativeControlV1AccountIsGriefable() public {
        bytes memory data = _data();
        bytes memory sig = _signV1(address(targetV1), data, 0);
        uint256 starved;
        for (uint256 gasLimit = SWEEP_FROM; gasLimit <= SWEEP_TO; gasLimit += SWEEP_STEP) {
            uint256 snapshot = vm.snapshotState();
            try accountV1.execute{gas: gasLimit}(address(targetV1), 0, data, 0, deadline, sig) {
                if (accountV1.nonce() == 1 && !targetV1.completed()) ++starved;
            } catch {}
            vm.revertToState(snapshot);
        }
        emit log_named_uint("v1: instruction consumed while the work was starved", starved);
        assertGt(starved, 0, "exploit did not reproduce against the v1 account");
    }

    // --- The individual cases ------------------------------------------------

    function test_innerCallSucceedsWithCommittedGas() public {
        bytes memory sig = _sign(address(target), _data(), CALL_GAS, 0);
        account.execute{gas: 3_000_000}(address(target), 0, _data(), CALL_GAS, 0, deadline, sig);
        assertTrue(target.completed());
        assertEq(account.nonce(), 1);
    }

    /// A genuine revert with adequate gas reverts everything, so the instruction stays
    /// unused and can be submitted again until its deadline.
    function test_genuineRevertLeavesInstructionUsableUntilDeadline() public {
        SwitchTarget switchTarget = new SwitchTarget();
        bytes memory data = abi.encodeCall(SwitchTarget.hit, ());
        bytes memory sig = _sign(address(switchTarget), data, 100_000, 0);
        vm.expectRevert(
            abi.encodeWithSelector(
                PQAccount.ExecutionFailed.selector, abi.encodeWithSignature("Error(string)", "closed")
            )
        );
        account.execute(address(switchTarget), 0, data, 100_000, 0, deadline, sig);
        assertEq(account.nonce(), 0);
        switchTarget.setOpen(true);
        account.execute(address(switchTarget), 0, data, 100_000, 0, deadline, sig);
        assertEq(switchTarget.hits(), 1);
        vm.expectRevert(PQAccount.InvalidNonce.selector);
        account.execute(address(switchTarget), 0, data, 100_000, 0, deadline, sig);
        vm.warp(deadline + 1);
        vm.expectRevert(PQAccount.Expired.selector);
        account.execute(address(switchTarget), 0, data, 100_000, 1, deadline, sig);
    }

    /// If the signer commits too little gas to a target that does not catch failures, the
    /// target runs out of gas and the whole transaction reverts.
    function test_targetExhaustingCommittedGasRevertsEverything() public {
        Work work = new Work();
        bytes memory data = abi.encodeCall(Work.run, (SLOTS));
        bytes memory sig = _sign(address(work), data, 300_000, 0);
        vm.expectPartialRevert(PQAccount.ExecutionFailed.selector);
        account.execute{gas: 3_000_000}(address(work), 0, data, 300_000, 0, deadline, sig);
        assertEq(account.nonce(), 0);
    }

    /// Limitation, not a relayer attack: if the signer commits too little gas to a target
    /// that catches failures, the target swallows its own out-of-gas and the instruction is
    /// consumed. Choosing enough callGas is the signer's responsibility.
    function test_underCommittedGasToCatchingTargetIsTheSignersChoice() public {
        bytes memory sig = _sign(address(target), _data(), 600_000, 0);
        account.execute{gas: 3_000_000}(address(target), 0, _data(), 600_000, 0, deadline, sig);
        assertEq(account.nonce(), 1);
        assertFalse(target.completed());
        assertTrue(target.caught());
    }

    /// A target that catches a failure unrelated to gas is the target's own business logic.
    function test_targetCatchingNonGasFailureIsRespected() public {
        target.setRefuseWork(true);
        bytes memory sig = _sign(address(target), _data(), CALL_GAS, 0);
        account.execute{gas: 3_000_000}(address(target), 0, _data(), CALL_GAS, 0, deadline, sig);
        assertEq(account.nonce(), 1);
        assertTrue(target.caught());
    }

    /// The relayer underfunds on purpose: the account refuses before calling the target.
    function test_deliberateStarvationRevertsWithInsufficientGas() public {
        bytes memory sig = _sign(address(target), _data(), CALL_GAS, 0);
        vm.expectRevert(PQAccount.InsufficientGas.selector);
        account.execute{gas: 1_200_000}(address(target), 0, _data(), CALL_GAS, 0, deadline, sig);
        assertEq(account.nonce(), 0);
        assertFalse(target.caught());
        // The same instruction still works once a relayer supplies enough gas.
        account.execute{gas: 3_000_000}(address(target), 0, _data(), CALL_GAS, 0, deadline, sig);
        assertTrue(target.completed());
    }

    /// Running the whole transaction out of gas (here, during signature verification)
    /// reverts everything; nothing is consumed.
    function test_outerOutOfGasRevertsEverything() public {
        bytes memory sig = _sign(address(target), _data(), CALL_GAS, 0);
        (bool ok,) = address(account).call{gas: 100_000}(
            abi.encodeCall(PQAccount.execute, (address(target), 0, _data(), CALL_GAS, 0, deadline, sig))
        );
        assertFalse(ok);
        assertEq(account.nonce(), 0);
    }

    function test_replayAfterSuccessIsRejected() public {
        bytes memory sig = _sign(address(target), _data(), CALL_GAS, 0);
        account.execute{gas: 3_000_000}(address(target), 0, _data(), CALL_GAS, 0, deadline, sig);
        vm.expectRevert(PQAccount.InvalidNonce.selector);
        account.execute{gas: 3_000_000}(address(target), 0, _data(), CALL_GAS, 0, deadline, sig);
    }

    /// The relayer cannot change the committed gas: callGas is part of the signed digest.
    function test_relayerCannotChangeCommittedGas() public {
        bytes memory sig = _sign(address(target), _data(), CALL_GAS, 0);
        vm.expectRevert(PQAccount.InvalidSignature.selector);
        account.execute{gas: 3_000_000}(address(target), 0, _data(), 100_000, 0, deadline, sig);
    }

    /// Fuzzed relayer gas and committed gas: whenever the instruction is consumed, the
    /// target received at least the committed gas.
    /// forge-config: default.fuzz.runs = 128
    function testFuzz_consumedInstructionAlwaysDeliveredCommittedGas(uint256 callGas, uint256 relayerGas) public {
        callGas = bound(callGas, 30_000, 2_000_000);
        relayerGas = bound(relayerGas, 200_000, 4_000_000);
        GasProbe probe = new GasProbe();
        bytes memory data = abi.encodeCall(GasProbe.record, ());
        bytes memory sig = _sign(address(probe), data, callGas, 0);
        try account.execute{gas: relayerGas}(address(probe), 0, data, callGas, 0, deadline, sig) {
            assertEq(account.nonce(), 1);
            // The probe reads gasleft() after a few opcodes and a cold storage write's access cost.
            assertGe(probe.seen() + 3_000, callGas, "target received less than the committed gas");
        } catch {
            assertEq(account.nonce(), 0);
        }
    }

    /// A value transfer to a cold contract is the costliest CALL the account makes to a
    /// contract; the target must still receive the committed gas (plus the 2,300 stipend).
    function test_valueTransferStillDeliversCommittedGas() public {
        PQAccount payer = new PQAccount(address(verifier), signer.publicKey(), 1 ether);
        vm.deal(address(payer), 1 ether);
        GasProbe probe = new GasProbe();
        bytes memory data = abi.encodeCall(GasProbe.record, ());
        bytes32 digest = payer.authorizationDigest(address(probe), 1 wei, data, 300_000, 0, deadline);
        bytes memory sig = signer.sign(0, abi.encodePacked(digest));
        uint256 snapshot = vm.snapshotState();
        uint256 lowest;
        for (uint256 gasLimit = 500_000; gasLimit <= 900_000; gasLimit += 1_000) {
            try payer.execute{gas: gasLimit}(address(probe), 1 wei, data, 300_000, 0, deadline, sig) {
                assertGe(probe.seen() + 3_000, 300_000);
                if (lowest == 0) lowest = gasLimit;
            } catch {
                assertEq(payer.nonce(), 0);
            }
            vm.revertToState(snapshot);
        }
        assertGt(lowest, 0, "no relayer gas limit completed the transfer");
        emit log_named_uint("lowest relayer gas that completed", lowest);
    }

    /// Measures the least callGas a signer rotation needs. Gas depends on the current and
    /// the next key size (new storage slots cost ~22k each; clearing old ones ~5k each).
    /// The SDK's rotationCallGas() must cover every direction, including ML-DSA-44 keys.
    function test_rotationGasNeedsByKeySize() public {
        AcceptAll permissive = new AcceptAll();
        bytes memory lmsKey = _key(56);
        bytes memory mldsaKey = _key(1312);
        PQAccount gauge = new PQAccount(address(permissive), lmsKey, 0);
        uint256 lmsToLms = _leastRotationGas(gauge, address(permissive), _key(56));
        uint256 lmsToMldsa = _leastRotationGas(gauge, address(permissive), mldsaKey);
        _rotate(gauge, address(permissive), mldsaKey, 2_000_000);
        uint256 mldsaToLms = _leastRotationGas(gauge, address(permissive), lmsKey);
        emit log_named_uint("least callGas, 56 -> 56 bytes", lmsToLms);
        emit log_named_uint("least callGas, 56 -> 1312 bytes", lmsToMldsa);
        emit log_named_uint("least callGas, 1312 -> 56 bytes", mldsaToLms);
        // rotationCallGas = 100,000 + 25,000 per 32-byte word of the larger key (src/migration.ts).
        assertLe(lmsToLms, 100_000 + 25_000 * 2);
        assertLe(lmsToMldsa, 100_000 + 25_000 * 41);
        assertLe(mldsaToLms, 100_000 + 25_000 * 41);
    }

    function _key(uint256 length) internal pure returns (bytes memory key) {
        key = new bytes(length);
        for (uint256 i; i < length; ++i) {
            key[i] = bytes1(uint8(i + 7));
        }
    }

    function _rotate(PQAccount gauge, address to, bytes memory key, uint256 callGas) internal returns (bool ok) {
        bytes memory data = abi.encodeCall(PQAccount.rotateSigner, (to, key));
        (ok,) = address(gauge).call{gas: 10_000_000}(
            abi.encodeCall(PQAccount.execute, (address(gauge), 0, data, callGas, gauge.nonce(), deadline, ""))
        );
    }

    /// Binary search: rotation success is monotonic in callGas.
    function _leastRotationGas(PQAccount gauge, address to, bytes memory key) internal returns (uint256) {
        uint256 low = 0;
        uint256 high = 2_000_000;
        while (high - low > 500) {
            uint256 mid = (low + high) / 2;
            uint256 snapshot = vm.snapshotState();
            bool ok = _rotate(gauge, to, key, mid);
            vm.revertToState(snapshot);
            if (ok) high = mid;
            else low = mid;
        }
        return high;
    }

    /// callGas + callGas/63 overflows near 2^256: checked arithmetic reverts everything.
    function test_maximumCallGasRevertsWithoutConsumingTheInstruction() public {
        bytes memory sig = _sign(address(target), _data(), type(uint256).max, 0);
        vm.expectRevert(abi.encodeWithSignature("Panic(uint256)", 0x11));
        account.execute{gas: 3_000_000}(address(target), 0, _data(), type(uint256).max, 0, deadline, sig);
        assertEq(account.nonce(), 0);
    }

    /// Zero committed gas cannot run contract code, so the call fails and nothing is consumed.
    function test_zeroCallGasToAContractRevertsEverything() public {
        bytes memory sig = _sign(address(target), _data(), 0, 0);
        vm.expectPartialRevert(PQAccount.ExecutionFailed.selector);
        account.execute{gas: 3_000_000}(address(target), 0, _data(), 0, 0, deadline, sig);
        assertEq(account.nonce(), 0);
    }

    /// A signature over the v1 encoding (domain version "1", no callGas) for this same
    /// account cannot authorize anything on the v2 account.
    function test_v1FormatSignatureIsRejectedByTheV2Account() public {
        bytes32 domain = keccak256(
            abi.encode(
                keccak256("EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)"),
                keccak256("PQAccount"),
                keccak256("1"),
                block.chainid,
                address(account)
            )
        );
        bytes32 call = keccak256(
            abi.encode(
                accountV1.CALL_TYPEHASH(),
                address(target),
                0,
                keccak256(_data()),
                0,
                deadline,
                account.signerHash(),
                account.signerEpoch()
            )
        );
        bytes memory sig = signer.sign(0, abi.encodePacked(keccak256(abi.encodePacked(hex"1901", domain, call))));
        vm.expectRevert(PQAccount.InvalidSignature.selector);
        account.execute{gas: 3_000_000}(address(target), 0, _data(), CALL_GAS, 0, deadline, sig);
    }

    /// The target receives exactly the committed gas, not everything that is left.
    function test_targetReceivesExactlyCommittedGas() public {
        GasProbe probe = new GasProbe();
        bytes memory data = abi.encodeCall(GasProbe.record, ());
        bytes memory sig = _sign(address(probe), data, 300_000, 0);
        account.execute{gas: 3_000_000}(address(probe), 0, data, 300_000, 0, deadline, sig);
        // gasleft() at the probe's first statement is the committed gas minus a few opcodes.
        assertLe(probe.seen(), 300_000);
        assertGt(probe.seen(), 300_000 - 2_000);
    }
}

contract AcceptAll {
    function verify(bytes calldata, bytes32, bytes calldata) external pure returns (bytes4) {
        return 0x024ad318;
    }
}

contract GasProbe {
    uint256 public seen = 1;

    function record() external payable {
        seen = gasleft();
    }
}
