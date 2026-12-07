#!/usr/bin/env python3
"""Aggregate local performance evidence without touching historical live results.

Validates compiler identity, reproduces independent invalid-signature verdicts,
records parameter coverage and separates local call brackets from live receipts.
"""
import hashlib
import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "examiner"))
from rfc8554 import verify_lms


def load(path):
    return json.loads((ROOT / path).read_text())


def decode(value):
    return bytes.fromhex(value.removeprefix("0x"))


def main():
    sources = ["test/OperationalGas.t.sol", "scripts/vectors/performance-fixtures.py", "scripts/analysis/performance-report.py",
               "contracts/crypto/LMS.sol", "contracts/crypto/HSS.sol", "contracts/crypto/VerifyStatus.sol",
               "contracts/adapters/ERC7913LMSVerifier.sol", "contracts/adapters/ERC7913HSSVerifier.sol",
               "contracts/accounts/PQAccount.sol", "contracts/examples/ProtectedCounter.sol", "test/utils/LMSTestSigner.sol"]
    bytecode = {}
    for name in ("ERC7913LMSVerifier", "ERC7913HSSVerifier", "PQAccount", "ProtectedCounter"):
        artifact = load(f"out/{name}.sol/{name}.json")
        metadata = artifact["metadata"]
        settings = metadata["settings"]
        if not (metadata["compiler"]["version"].startswith("0.8.28+") and settings["evmVersion"] == "cancun"
                and settings["optimizer"] == {"enabled": True, "runs": 10000} and not settings.get("viaIR", False)):
            raise ValueError("Unexpected compiler/settings for " + name)
        bytecode[name] = {"creationBytes": len(decode(artifact["bytecode"]["object"])),
                          "runtimeBytes": len(decode(artifact["deployedBytecode"]["object"])),
                          "artifactSha256": hashlib.sha256((ROOT / f"out/{name}.sol/{name}.json").read_bytes()).hexdigest()}

    coverage = set()
    def key_coverage(key):
        k = decode(key)
        coverage.add((int.from_bytes(k[:4], "big"), int.from_bytes(k[4:8], "big")))
    for item in load("test/vectors/lmsgo/gas.json")["sets"]:
        key_coverage(item["publicKey"])
    for file in ("vectors", "tall"):
        for item in load(f"test/vectors/lmsgo/{file}.json")["cases"]:
            if item["valid"]:
                key_coverage(item["publicKey"])
    for case in load("test/vectors/rfc8554/vectors.json")["cases"]:
        for item in case["lms"]:
            key_coverage(item["publicKey"])
    legacy_coverage = set(coverage)
    extended_report = load("evidence/parameter-coverage.json")
    extended_file = ROOT / "test/vectors/coverage.json"
    if extended_report["mismatches"] or hashlib.sha256(extended_file.read_bytes()).hexdigest() != extended_report["fixtureSha256"]:
        raise ValueError("Extended coverage evidence is stale or failed")
    full_pairs, sparse_pairs = set(), set()
    for item in load("test/vectors/coverage.json")["lms"]:
        pair = (item["lmsType"], item["otsType"])
        (full_pairs if item["origin"] == "full-tree-lms-go" else sparse_pairs).add(pair)
        key_coverage(item["publicKey"])
    matrix = []
    for lms_type in range(5, 10):
        for ots_type, width, p in ((1, 1, 265), (2, 2, 133), (3, 4, 67), (4, 8, 34)):
            height = (lms_type - 4) * 5
            signature = 44 + 32 * p + 32 * height
            matrix.append({"lmsType": lms_type, "height": height, "otsType": ots_type, "width": width,
                           "parserAccepts": True, "hasValidFixture": (lms_type, ots_type) in coverage,
                           "hasLegacyValidFixture": (lms_type, ots_type) in legacy_coverage,
                           "hasNewCompleteTreeFixture": (lms_type, ots_type) in full_pairs,
                           "hasNewSparsePathFixture": (lms_type, ots_type) in sparse_pairs,
                           "signatureBytes": signature, "signatureAloneExceedsCanonicalUserOp8192Bytes": signature > 8192,
                           "conservativeSha256CallBound": p * ((1 << width) - 1) + height + 3})
    adversarial = load("test/vectors/performance-adversarial.json")["adversarialCases"]
    for item in adversarial:
        if verify_lms(decode(item["publicKey"]), decode(item["digest"]), decode(item["signature"])):
            raise ValueError("High-work negative control was unexpectedly a valid signature")
    measured = {name: load("evidence/performance-" + name + ".json")
                for name in ("lms-failures", "hss-failures", "shared", "account", "bounded")}
    if len(measured["lms-failures"]) != 5 or len(measured["hss-failures"]) != 2:
        raise ValueError("Missing required measured parameter cases")
    local_conditions = {"compiler": "0.8.28", "evm": "cancun", "optimizerRuns": 10000, "viaIR": False,
                        "scope": "External call execution brackets; account probe additionally cools known account/key/counter slots",
                        "transactionIntrinsicCalldataAndRefundAdjustmentIncluded": False,
                        "coldAddressNote": "Cancun considers SHA256 precompile warm. Current Foundry vm.cool does not by itself prove a fresh-transaction access list; see PERFORMANCE.md repeated-call observation."}
    inputs = ["test/vectors/lmsgo/gas.json", "test/vectors/lmsgo/vectors.json", "test/vectors/lmsgo/tall.json",
              "test/vectors/rfc8554/vectors.json", "test/vectors/performance-adversarial.json"]
    memory = load("evidence/memory.json")
    memory_examined = load("evidence/memory-examined.json")
    if memory_examined["mismatches"]:
        raise ValueError("Memory examination failed")
    summary = {"schemaVersion": 2, "sourceCommit": subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=ROOT, text=True).strip(),
               "sourceDirty": bool(subprocess.check_output(["git", "status", "--porcelain", "--", ".", ":(exclude)evidence"], cwd=ROOT, text=True).strip()),
               "localConditions": local_conditions, "bytecode": bytecode, "measured": measured,
               "parameterCoverage": matrix, "independentHighWorkInvalidCases": len(adversarial),
               "hssCoverage": {"acceptedLevelsInParser": [1, 2, 3, 4, 5, 6, 7, 8],
                               "validOfficialFixturesAtLevels": [2], "digestAdapterValidTestAtLevels": list(range(1, 9)),
                               "generatedHierarchyTreeHeight": 5,
                               "allLevelParameterCombinationsCovered": False},
               "memory": {"peakVerifierMemoryBytes": None,
                          "globalWorstCaseEstablished": False,
                          "sampledVerifierFramePeaks": {c["label"]: c["analysis"]["peakBytes"] for c in memory["cases"]},
                          "report": "evidence/memory.json",
                          "examinerChecks": len(memory_examined["checks"]),
                          "status": "Actual sampled deployed frames measured by bounded host-streamed traces. No global worst-case bound. Initial Foundry in-EVM trace experiment failed; see MEMORY.md."},
               "extendedCoverage": {"legacyValidPairs": len(legacy_coverage), "newFullTreePairs": len(full_pairs),
                                    "newSparsePathPairs": len(sparse_pairs), "report": "evidence/parameter-coverage.json"},
               "adoptionReferences": {"canonicalMempoolValidationGas": 500000, "canonicalPackedUserOpBytes": 8192,
                                     "source": "https://eips.ethereum.org/EIPS/eip-7562", "userOperationIntegrationTested": False},
               "sourceSha256": {p: hashlib.sha256((ROOT / p).read_bytes()).hexdigest() for p in sources},
               "fixtureSha256": {p: hashlib.sha256((ROOT / p).read_bytes()).hexdigest() for p in inputs},
               "limits": ["No throughput or block-share guarantee", "No actual-fork gas equivalence with Sepolia",
                          "Finite public randomizer search is not a worst-case gas proof", "Full-account gas uses H5/W4 test keys; live H10/W4 receipts remain separate",
                          "All parser pairs/depths have finite verification fixtures; not all honest tall trees or HSS parameter combinations", "No independent professional audit"]}
    (ROOT / "evidence/performance.json").write_text(json.dumps(summary, indent=2) + "\n")
    print(json.dumps({"measuredLmsSets": 5, "officialHssCases": 2, "independentHighWorkInvalidCases": len(adversarial),
                      "validParameterPairsWithFixtures": len(coverage), "parserParameterPairs": len(matrix),
                      "output": "evidence/performance.json"}))


if __name__ == "__main__":
    main()
