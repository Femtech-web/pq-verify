// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {Test} from "forge-std/Test.sol";
import {IERC7913SignatureVerifier} from "../contracts/interfaces/IERC7913SignatureVerifier.sol";
import {ERC7913LMSVerifier} from "../contracts/adapters/ERC7913LMSVerifier.sol";
import {BenchPhilogyVerifier} from "../benchmarks/philogy/BenchPhilogyVerifier.sol";

/// Identical fresh-frame ABI/STATICCALL boundary for each algorithm.
contract FairVerificationProbe {
    function measure(IERC7913SignatureVerifier verifier, bytes calldata key, bytes32 digest, bytes calldata signature)
        external
        view
        returns (uint256 used, bytes4 magic)
    {
        uint256 start = gasleft();
        magic = verifier.verify(key, digest, signature);
        used = start - gasleft();
    }
}

contract PhilogyBaselineTest is Test {
    struct Sample {
        bytes digest;
        bytes lmsKey;
        bytes lmsSignature;
        bytes philogyKey;
        bytes philogySignature;
    }

    struct Stats {
        uint256 minimum;
        uint256 maximum;
        uint256 total;
        uint256 calldataBytes;
        uint256 calldataGasTotal;
        uint256 calldataFloorTotal;
    }

    bytes4 private constant VALID = IERC7913SignatureVerifier.verify.selector;

    function _samples() private view returns (Sample[] memory) {
        string memory json = vm.readFile(string.concat(vm.projectRoot(), "/test/vectors/philogy.json"));
        return abi.decode(
            vm.parseJsonTypeArray(
                json,
                ".samples",
                "Sample(bytes digest,bytes lmsKey,bytes lmsSignature,bytes philogyKey,bytes philogySignature)"
            ),
            (Sample[])
        );
    }

    function test_fairBareVerificationBenchmark() public {
        Sample[] memory samples = _samples();
        assertEq(samples.length, 32);
        ERC7913LMSVerifier lms = new ERC7913LMSVerifier();
        BenchPhilogyVerifier philogy = new BenchPhilogyVerifier();
        FairVerificationProbe probe = new FairVerificationProbe();
        Stats memory lmsStats;
        Stats memory philogyStats;
        lmsStats.minimum = type(uint256).max;
        philogyStats.minimum = type(uint256).max;
        for (uint256 i = 0; i < samples.length; ++i) {
            Sample memory sample = samples[i];
            assertEq(sample.digest.length, 32);
            bytes32 digest = bytes32(sample.digest);
            // Both calls start with a cold verifier address; the SHA-256
            // precompile remains warm as required by Ethereum's access rules.
            vm.cool(address(lms));
            (uint256 lmsGas, bytes4 lmsResult) = probe.measure(lms, sample.lmsKey, digest, sample.lmsSignature);
            vm.cool(address(philogy));
            (uint256 philogyGas, bytes4 philogyResult) =
                probe.measure(philogy, sample.philogyKey, digest, sample.philogySignature);
            assertEq(lmsResult, VALID);
            assertEq(philogyResult, VALID);
            _add(lmsStats, lmsGas, sample.lmsKey, digest, sample.lmsSignature);
            _add(philogyStats, philogyGas, sample.philogyKey, digest, sample.philogySignature);
        }
        string memory lmsRow = _row("lms", lmsStats, 56, 2508, samples.length);
        string memory philogyRow = _row("philogy", philogyStats, 32, 9216, samples.length);
        vm.serializeString("benchmark", "lmsH10W4", lmsRow);
        vm.serializeString("benchmark", "philogyOneTime", philogyRow);
        vm.serializeString("benchmark", "solc", "0.8.28");
        vm.serializeString("benchmark", "evm", "cancun");
        vm.serializeUint("benchmark", "optimizerRuns", 10000);
        vm.serializeBool("benchmark", "viaIR", false);
        string memory result = vm.serializeString(
            "benchmark", "scope", "Cold external ERC7913 ABI/STATICCALL execution; no account action or key rotation"
        );
        vm.writeJson(result, string.concat(vm.projectRoot(), "/evidence/philogy-bare-gas.json"));
        emit log_named_uint("LMS H10/W4 mean execution gas", lmsStats.total / samples.length);
        emit log_named_uint("Philogy mean execution gas", philogyStats.total / samples.length);
    }

    function test_independentPhilogyFixturesRejectModifiedInputs() public {
        Sample[] memory samples = _samples();
        BenchPhilogyVerifier verifier = new BenchPhilogyVerifier();
        for (uint256 i = 0; i < samples.length; ++i) {
            Sample memory sample = samples[i];
            bytes32 digest = bytes32(sample.digest);
            assertEq(verifier.verify(sample.philogyKey, digest, sample.philogySignature), VALID);
            assertEq(
                verifier.verify(sample.philogyKey, digest ^ bytes32(uint256(1)), sample.philogySignature),
                bytes4(0xffffffff)
            );
            assertEq(
                verifier.verify(samples[(i + 1) % samples.length].philogyKey, digest, sample.philogySignature),
                bytes4(0xffffffff)
            );
            sample.philogySignature[i * 9 * 32] ^= 0x01;
            assertEq(verifier.verify(sample.philogyKey, digest, sample.philogySignature), bytes4(0xffffffff));
        }
    }

    function test_benchmarkWrapperRejectsNoncanonicalLengths() public {
        Sample memory sample = _samples()[0];
        BenchPhilogyVerifier verifier = new BenchPhilogyVerifier();
        bytes32 digest = bytes32(sample.digest);
        assertEq(verifier.verify(hex"", digest, sample.philogySignature), bytes4(0xffffffff));
        assertEq(
            verifier.verify(bytes.concat(sample.philogyKey, hex"00"), digest, sample.philogySignature),
            bytes4(0xffffffff)
        );
        assertEq(
            verifier.verify(sample.philogyKey, digest, bytes.concat(sample.philogySignature, hex"00")),
            bytes4(0xffffffff)
        );
        bytes memory truncated = new bytes(9215);
        assertEq(verifier.verify(sample.philogyKey, digest, truncated), bytes4(0xffffffff));
    }

    function _add(Stats memory stats, uint256 used, bytes memory key, bytes32 digest, bytes memory signature)
        private
        pure
    {
        if (used < stats.minimum) stats.minimum = used;
        if (used > stats.maximum) stats.maximum = used;
        stats.total += used;
        bytes memory encoded = abi.encodeCall(IERC7913SignatureVerifier.verify, (key, digest, signature));
        uint256 zero;
        for (uint256 j = 0; j < encoded.length; ++j) {
            if (encoded[j] == 0) ++zero;
        }
        uint256 nonzero = encoded.length - zero;
        stats.calldataBytes = encoded.length;
        stats.calldataGasTotal += 4 * zero + 16 * nonzero;
        stats.calldataFloorTotal += 21000 + 10 * zero + 40 * nonzero;
    }

    function _row(string memory name, Stats memory stats, uint256 keyBytes, uint256 signatureBytes, uint256 count)
        private
        returns (string memory)
    {
        vm.serializeUint(name, "samples", count);
        vm.serializeUint(name, "publicKeyBytes", keyBytes);
        vm.serializeUint(name, "signatureBytes", signatureBytes);
        vm.serializeUint(name, "minExecutionGas", stats.minimum);
        vm.serializeUint(name, "meanExecutionGas", stats.total / count);
        vm.serializeUint(name, "maxExecutionGas", stats.maximum);
        vm.serializeUint(name, "callDataBytes", stats.calldataBytes);
        vm.serializeUint(name, "meanStandardCalldataGas", stats.calldataGasTotal / count);
        return vm.serializeUint(name, "meanPragueCalldataFloorIncludingBase", stats.calldataFloorTotal / count);
    }
}
