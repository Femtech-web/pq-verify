// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {Test} from "forge-std/Test.sol";
import {IERC7913SignatureVerifier} from "../contracts/interfaces/IERC7913SignatureVerifier.sol";
import {ERC7913LMSVerifier} from "../contracts/adapters/ERC7913LMSVerifier.sol";
import {VerifyStatus} from "../contracts/crypto/VerifyStatus.sol";
import {VerifyHarness} from "./utils/VerifyHarness.sol";
import {PQAccount} from "../contracts/accounts/PQAccount.sol";
import {ProtectedCounter} from "../contracts/examples/ProtectedCounter.sol";
import {LMSTestSigner} from "./utils/LMSTestSigner.sol";

// Gas each test instruction commits to its target call.
uint256 constant GAS = 200_000;

contract OperationalProbe {
    function verify(IERC7913SignatureVerifier verifier, bytes calldata key, bytes32 digest, bytes calldata signature)
        external
        view
        returns (uint256 used, bytes4 magic)
    {
        uint256 beforeGas = gasleft();
        magic = verifier.verify(key, digest, signature);
        used = beforeGas - gasleft();
    }

    function hss(VerifyHarness verifier, bytes calldata key, bytes calldata message, bytes calldata signature)
        external
        view
        returns (uint256 used, VerifyStatus status)
    {
        uint256 beforeGas = gasleft();
        status = verifier.hss(key, message, signature);
        used = beforeGas - gasleft();
    }

    function repeat(
        IERC7913SignatureVerifier verifier,
        bytes calldata key,
        bytes32 digest,
        bytes calldata signature,
        uint256 count
    ) external view returns (uint256[] memory costs) {
        costs = new uint256[](count);
        for (uint256 i; i < count; ++i) {
            uint256 beforeGas = gasleft();
            bytes4 magic = verifier.verify(key, digest, signature);
            costs[i] = beforeGas - gasleft();
            require(magic == IERC7913SignatureVerifier.verify.selector, "invalid repeated control");
        }
    }

    function account(address target, bytes calldata payload)
        external
        returns (uint256 used, bool success, bytes memory returned)
    {
        uint256 beforeGas = gasleft();
        (success, returned) = target.call(payload);
        used = beforeGas - gasleft();
    }
}

contract OperationalFailureTarget {
    error DeliberateFailure();

    function fail() external pure {
        revert DeliberateFailure();
    }
}

contract OperationalGasTest is Test {
    struct GasSet {
        bytes[] digests;
        uint256 lmsType;
        uint256 otsType;
        bytes publicKey;
        bytes[] signatures;
    }

    struct Adversarial {
        uint256 baselineChainHashes;
        uint256 chainHashes;
        bytes digest;
        uint256 lmsType;
        uint256 otsType;
        bytes publicKey;
        uint256 searchCandidates;
        bytes signature;
    }

    struct Scenario {
        LMSTestSigner oldSigner;
        LMSTestSigner nextSigner;
        ERC7913LMSVerifier oldVerifier;
        ERC7913LMSVerifier nextVerifier;
        PQAccount account;
        ProtectedCounter counter;
        OperationalProbe probe;
    }
    bytes4 private constant VALID = IERC7913SignatureVerifier.verify.selector;

    function _sets() private view returns (GasSet[] memory) {
        string memory input = vm.readFile(string.concat(vm.projectRoot(), "/test/vectors/lmsgo/gas.json"));
        return abi.decode(
            vm.parseJsonTypeArray(
                input,
                ".sets",
                "GasSet(bytes[] digests,uint256 lmsType,uint256 otsType,bytes publicKey,bytes[] signatures)"
            ),
            (GasSet[])
        );
    }

    function _measure(
        OperationalProbe probe,
        ERC7913LMSVerifier verifier,
        bytes memory key,
        bytes32 digest,
        bytes memory sig,
        bool valid
    ) private returns (uint256 used) {
        vm.cool(address(verifier));
        bytes4 magic;
        (used, magic) = probe.verify(verifier, key, digest, sig);
        assertEq(magic, valid ? VALID : bytes4(0xffffffff));
    }

    function test_lmsFailurePathsAndAdversarialWork() public {
        GasSet[] memory sets = _sets();
        string memory adversarialJson =
            vm.readFile(string.concat(vm.projectRoot(), "/test/vectors/performance-adversarial.json"));
        Adversarial[] memory cases = abi.decode(
            vm.parseJsonTypeArray(
                adversarialJson,
                ".adversarialCases",
                "Adversarial(uint256 baselineChainHashes,uint256 chainHashes,bytes digest,uint256 lmsType,uint256 otsType,bytes publicKey,uint256 searchCandidates,bytes signature)"
            ),
            (Adversarial[])
        );
        ERC7913LMSVerifier verifier = new ERC7913LMSVerifier();
        OperationalProbe probe = new OperationalProbe();
        string memory output;
        for (uint256 s; s < sets.length; ++s) {
            string memory rowKey =
                string.concat("lms", vm.toString(sets[s].lmsType), "ots", vm.toString(sets[s].otsType));
            output = vm.serializeString("lmsFailureSets", rowKey, _lmsRow(probe, verifier, sets[s], cases[s]));
        }
        vm.writeJson(output, string.concat(vm.projectRoot(), "/evidence/performance-lms-failures.json"));
    }

    function _lmsRow(
        OperationalProbe probe,
        ERC7913LMSVerifier verifier,
        GasSet memory set,
        Adversarial memory adversarial
    ) private returns (string memory) {
        bytes32 digest = bytes32(set.digests[0]);
        bytes memory sig = set.signatures[0];
        string memory rowKey = string.concat("lms", vm.toString(set.lmsType), "ots", vm.toString(set.otsType));
        vm.serializeUint(rowKey, "signatureBytes", sig.length);
        vm.serializeUint(rowKey, "validGas", _measure(probe, verifier, set.publicKey, digest, sig, true));
        vm.serializeUint(
            rowKey, "earlyMalformedGas", _measure(probe, verifier, set.publicKey, digest, hex"0000000000", false)
        );
        vm.serializeUint(
            rowKey,
            "noncanonicalTrailingByteGas",
            _measure(probe, verifier, set.publicKey, digest, bytes.concat(sig, hex"00"), false)
        );
        bytes memory bad = bytes.concat(sig);
        bad[bad.length - 1] ^= 0x01;
        assertEq(uint8(verifier.check(set.publicKey, digest, bad)), uint8(VerifyStatus.RootMismatch));
        vm.serializeUint(rowKey, "lateRootInvalidGas", _measure(probe, verifier, set.publicKey, digest, bad, false));
        assertEq(adversarial.lmsType, set.lmsType);
        assertEq(adversarial.otsType, set.otsType);
        assertEq(adversarial.publicKey, set.publicKey);
        assertEq(adversarial.digest, set.digests[0]);
        assertEq(uint8(verifier.check(set.publicKey, digest, adversarial.signature)), uint8(VerifyStatus.RootMismatch));
        vm.serializeUint(
            rowKey,
            "searchedHighWorkRootInvalidGas",
            _measure(probe, verifier, set.publicKey, digest, adversarial.signature, false)
        );
        vm.serializeUint(rowKey, "highWorkChainHashes", adversarial.chainHashes);
        vm.serializeUint(rowKey, "baselineChainHashes", adversarial.baselineChainHashes);
        return vm.serializeUint(rowKey, "randomizerSearchCandidates", adversarial.searchCandidates);
    }

    function test_hssEarlyAndLateFailurePaths() public {
        string memory input = vm.readFile(string.concat(vm.projectRoot(), "/test/vectors/rfc8554/vectors.json"));
        VerifyHarness verifier = new VerifyHarness();
        OperationalProbe probe = new OperationalProbe();
        string memory output;
        for (uint256 i; i < 2; ++i) {
            string memory path = string.concat(".cases[", vm.toString(i), "].hss");
            bytes memory key = vm.parseJsonBytes(input, string.concat(path, ".publicKey"));
            bytes memory message = vm.parseJsonBytes(input, string.concat(path, ".message"));
            bytes memory sig = vm.parseJsonBytes(input, string.concat(path, ".signature"));
            string memory label = string.concat("rfcCase", vm.toString(i + 1));
            vm.serializeUint(label, "signatureBytes", sig.length);
            vm.serializeUint(label, "messageBytes", message.length);
            vm.serializeUint(label, "validGas", _hss(probe, verifier, key, message, sig, VerifyStatus.Valid));
            vm.serializeUint(
                label, "earlyMalformedGas", _hss(probe, verifier, key, message, hex"00", VerifyStatus.SignatureLength)
            );
            {
                bytes memory first = bytes.concat(sig);
                first[44] ^= 0x01;
                vm.serializeUint(
                    label, "firstLevelInvalidGas", _hss(probe, verifier, key, message, first, VerifyStatus.RootMismatch)
                );
            }
            {
                bytes memory last = bytes.concat(sig);
                last[last.length - 1] ^= 0x01;
                vm.serializeUint(
                    label, "lastLevelInvalidGas", _hss(probe, verifier, key, message, last, VerifyStatus.RootMismatch)
                );
            }
            string memory row = vm.serializeUint(
                label,
                "lastLevelTrailingByteGas",
                _hss(probe, verifier, key, message, bytes.concat(sig, hex"00"), VerifyStatus.SignatureLength)
            );
            output = vm.serializeString("hssFailureCases", label, row);
        }
        vm.writeJson(output, string.concat(vm.projectRoot(), "/evidence/performance-hss-failures.json"));
    }

    function _hss(
        OperationalProbe probe,
        VerifyHarness verifier,
        bytes memory key,
        bytes memory message,
        bytes memory sig,
        VerifyStatus expected
    ) private returns (uint256 used) {
        vm.cool(address(verifier));
        VerifyStatus status;
        (used, status) = probe.hss(verifier, key, message, sig);
        assertEq(uint8(status), uint8(expected));
    }

    function test_sharedVerifierRepeatedCalls() public {
        GasSet memory set = _sets()[2];
        ERC7913LMSVerifier verifier = new ERC7913LMSVerifier();
        OperationalProbe first = new OperationalProbe();
        OperationalProbe second = new OperationalProbe();
        vm.cool(address(verifier));
        uint256[] memory ten = first.repeat(verifier, set.publicKey, bytes32(set.digests[0]), set.signatures[0], 10);
        // A second independent caller shares immutable verifier code; no key or
        // replay state is installed in the verifier by the first caller.
        uint256[] memory other = second.repeat(verifier, set.publicKey, bytes32(set.digests[0]), set.signatures[0], 2);
        vm.serializeUint("repeated", "calls", ten.length);
        vm.serializeUint("repeated", "perCallExecutionGas", ten);
        vm.serializeUint("repeated", "secondCallerExecutionGas", other);
        string memory output = vm.serializeString(
            "repeated",
            "scope",
            "Same transaction, fresh verifier frames; vm.cool requested before first call; observed access/memory behavior is not a fresh-transaction proof; repeated proof is not repeated account authorization"
        );
        vm.writeJson(output, string.concat(vm.projectRoot(), "/evidence/performance-shared.json"));
    }

    function test_boundedCallerFailsClosedWhenVerificationRunsOutOfGas() public {
        GasSet memory set = _sets()[3]; // Authentic H10/W8 signature.
        ERC7913LMSVerifier verifier = new ERC7913LMSVerifier();
        bytes memory input = abi.encodeCall(
            IERC7913SignatureVerifier.verify, (set.publicKey, bytes32(set.digests[0]), set.signatures[0])
        );
        uint256 start = gasleft();
        (bool success, bytes memory returned) = address(verifier).staticcall{gas: 50000}(input);
        uint256 used = start - gasleft();
        // An exhausted verifier is a failed call, never signature success.
        assertFalse(success);
        assertEq(returned.length, 0);
        vm.serializeUint("bounded", "forwardedGasLimit", 50000);
        vm.serializeUint("bounded", "externalCallBracketGas", used);
        vm.serializeBool("bounded", "callSucceeded", success);
        string memory output = vm.serializeUint("bounded", "returnedBytes", returned.length);
        vm.writeJson(output, string.concat(vm.projectRoot(), "/evidence/performance-bounded.json"));
    }

    function _execute(
        PQAccount account,
        LMSTestSigner signer,
        address target,
        bytes memory data,
        uint256 nonce,
        uint32 leaf
    ) private view returns (bytes memory) {
        uint256 deadline = 10000;
        bytes32 digest = account.authorizationDigest(target, 0, data, GAS, nonce, deadline);
        return abi.encodeCall(
            account.execute, (target, 0, data, GAS, nonce, deadline, signer.sign(leaf, abi.encodePacked(digest)))
        );
    }

    function _account(
        OperationalProbe probe,
        PQAccount account,
        address verifier,
        address target,
        bytes memory payload,
        bytes4 error
    ) private returns (uint256 used) {
        vm.cool(address(account));
        vm.cool(verifier);
        vm.cool(target);
        for (uint256 slot; slot < 5; ++slot) {
            vm.coolSlot(address(account), bytes32(slot));
        }
        bytes32 base = keccak256(abi.encode(uint256(1)));
        vm.coolSlot(address(account), base);
        vm.coolSlot(address(account), bytes32(uint256(base) + 1));
        vm.coolSlot(target, bytes32(0));
        bool success;
        bytes memory returned;
        (used, success, returned) = probe.account(address(account), payload);
        assertEq(success, error == 0);
        if (error != 0) assertEq(bytes4(returned), error);
    }

    function test_fullAccountActionsAndAuthorizedMigration() public {
        vm.chainId(31337);
        vm.warp(100);
        Scenario memory s;
        s.oldSigner = new LMSTestSigner(3, bytes16(uint128(910)), bytes32(uint256(911)));
        s.nextSigner = new LMSTestSigner(3, bytes16(uint128(912)), bytes32(uint256(913)));
        s.oldVerifier = new ERC7913LMSVerifier();
        s.nextVerifier = new ERC7913LMSVerifier();
        s.account = new PQAccount(address(s.oldVerifier), s.oldSigner.publicKey(), 0);
        s.counter = new ProtectedCounter(address(s.account));
        s.probe = new OperationalProbe();
        bytes memory valid =
            _execute(s.account, s.oldSigner, address(s.counter), abi.encodeCall(s.counter.setNumber, (42)), 0, 0);
        {
            OperationalFailureTarget failure = new OperationalFailureTarget();
            bytes memory fail =
                _execute(s.account, s.oldSigner, address(failure), abi.encodeCall(failure.fail, ()), 0, 1);
            vm.serializeUint(
                "accountActions",
                "downstreamFailureGas",
                _account(
                    s.probe,
                    s.account,
                    address(s.oldVerifier),
                    address(failure),
                    fail,
                    PQAccount.ExecutionFailed.selector
                )
            );
        }
        assertEq(s.account.nonce(), 0);
        vm.serializeUint(
            "accountActions",
            "firstProtectedWriteGas",
            _account(s.probe, s.account, address(s.oldVerifier), address(s.counter), valid, bytes4(0))
        );
        assertEq(s.counter.number(), 42);
        assertEq(s.account.nonce(), 1);
        vm.serializeUint(
            "accountActions",
            "replayedActionGas",
            _account(
                s.probe, s.account, address(s.oldVerifier), address(s.counter), valid, PQAccount.InvalidNonce.selector
            )
        );
        bytes memory future =
            _execute(s.account, s.oldSigner, address(s.counter), abi.encodeCall(s.counter.setNumber, (99)), 2, 2);
        bytes memory rotate = _execute(
            s.account,
            s.oldSigner,
            address(s.account),
            abi.encodeCall(s.account.rotateSigner, (address(s.nextVerifier), s.nextSigner.publicKey())),
            1,
            3
        );
        vm.serializeUint(
            "accountActions",
            "keyAndVerifierRotationGas",
            _account(s.probe, s.account, address(s.oldVerifier), address(s.account), rotate, bytes4(0))
        );
        assertEq(s.account.nonce(), 2);
        assertEq(s.account.signerEpoch(), 2);
        vm.serializeUint(
            "accountActions",
            "retiredFutureAuthorizationGas",
            _account(
                s.probe,
                s.account,
                address(s.nextVerifier),
                address(s.counter),
                future,
                PQAccount.InvalidSignature.selector
            )
        );
        bytes memory next =
            _execute(s.account, s.nextSigner, address(s.counter), abi.encodeCall(s.counter.setNumber, (43)), 2, 0);
        vm.serializeUint(
            "accountActions",
            "newSignerProtectedWriteGas",
            _account(s.probe, s.account, address(s.nextVerifier), address(s.counter), next, bytes4(0))
        );
        assertEq(s.counter.number(), 43);
        assertEq(s.account.nonce(), 3);
        vm.serializeUint("accountActions", "signatureBytes", 2348);
        vm.serializeUint("accountActions", "validExecuteCalldataBytes", valid.length);
        string memory output = vm.serializeString(
            "accountActions",
            "scope",
            "Explicit address and known account/key/counter-slot vm.cool requests; local Cancun external CALL bracket includes account+target; H5/W4 public test signer; no transaction intrinsic/calldata gas or refund subtraction"
        );
        vm.writeJson(output, string.concat(vm.projectRoot(), "/evidence/performance-account.json"));
    }
}
