#!/usr/bin/env python3
"""Independent root-frame-only ML-DSA memory, cryptographic and receipt checks."""
import argparse
import gzip
import hashlib
import json
from pathlib import Path
from urllib.parse import urlparse
from dilithium_py.ml_dsa import ML_DSA_44
from pqcrypto.sign.ml_dsa_44 import verify as c_verify
from live import ROOT, Rpc, address, dynamic, hx, keccak, raw, selector, word
from memory_trace import trace_events


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--rpc", required=True)
    p.add_argument("--ca-file", default="/etc/ssl/cert.pem" if Path("/etc/ssl/cert.pem").exists() else None)
    args = p.parse_args()
    if urlparse(args.rpc).hostname not in ("127.0.0.1", "localhost", "::1"):
        raise ValueError("ML-DSA memory examination is local-only")
    rpc = Rpc(args.rpc, ca_file=args.ca_file)
    m = json.loads((ROOT / "evidence/mldsa-memory.json").read_text())
    checks = []
    def check(name, passed):
        checks.append({"check": name, "passed": bool(passed)})
    check("local chain", int(rpc.call("eth_chainId", []), 16) == 31337)
    for p, sha in m["sourceSha256"].items():
        check("source " + p, hashlib.sha256((ROOT / p).read_bytes()).hexdigest() == sha)
    check("fixture pin", hashlib.sha256((ROOT / m["fixture"]).read_bytes()).hexdigest() == m["fixtureSha256"])
    fixture = json.loads((ROOT / "algorithms/mldsa44/test/vectors/verification.json").read_text())["derivedCases"][0]
    check("fixed public fixture", fixture["label"] == "derived:valid-32-byte-digest" and fixture["expected"] is True
          and m["fixture"] == "algorithms/mldsa44/test/vectors/verification.json" and m["publicKey"] == fixture["publicKey"])
    check("exact two scenarios", [item["label"] for item in m["cases"]] == ["valid", "late-invalid-challenge"])
    for name, item in m["deployments"].items():
        code = raw(rpc.call("eth_getCode", [item["address"], "latest"]))
        check(name + " actual runtime", code == raw(item["runtimeCode"]) and hx(keccak(code)) == item["runtimeKeccak256"])
    artifact = json.loads((ROOT / "algorithms/mldsa44/out/MLDSA44Verifier.sol/MLDSA44Verifier.json").read_text())
    meta = artifact["metadata"]
    check("isolated compiler profile", meta["compiler"]["version"].startswith("0.8.28+") and meta["settings"]["evmVersion"] == "cancun"
          and meta["settings"]["optimizer"] == {"enabled": True, "runs": 10000} and meta["settings"].get("viaIR") is True)
    for name, entry in meta["sources"].items():
        check("core compiler source " + name, hx(keccak((ROOT / "algorithms/mldsa44" / name).read_bytes())) == entry["keccak256"])
    expected = bytearray(raw(artifact["deployedBytecode"]["object"]))
    refs = artifact["deployedBytecode"]["immutableReferences"]
    if len(refs) != 1:
        raise ValueError("Unknown core immutable layout")
    for places in refs.values():
        for place in places:
            if place["length"] != 32:
                raise ValueError("Unknown helper immutable encoding")
            expected[place["start"]:place["start"] + 32] = address(m["deployments"]["helper"]["address"])
    check("core runtime exact helper binding", bytes(expected) == raw(m["deployments"]["core"]["runtimeCode"]))
    check("helper known content", m["deployments"]["helper"]["runtimeKeccak256"] == "0x4afb4435879cdf8e50474c7aab2bc3a679caed432550ad6dba64f509309a817b")
    check("prepared key exact public fixture", raw(m["deployments"]["preparedKey"]["runtimeCode"]) == raw(fixture["preparedBlob"]))
    # A second extent formulation, applied ONLY to core depth 1. Repeated
    # helper invocations have separate memory and are never merged into this.
    regions = {"KECCAK256": [(0, 1)], "SHA3": [(0, 1)], "RETURN": [(0, 1)], "REVERT": [(0, 1)],
               "CALLDATACOPY": [(0, 2)], "CODECOPY": [(0, 2)], "RETURNDATACOPY": [(0, 2)],
               "EXTCODECOPY": [(1, 3)], "MCOPY": [(0, 2), (1, 2)],
               "STATICCALL": [(2, 3), (4, 5)]}
    for item in m["cases"]:
        valid_signature = raw(fixture["signature"])
        expected_valid = item["label"] == "valid"
        expected_signature = valid_signature if expected_valid else bytes([valid_signature[0] ^ 1]) + valid_signature[1:]
        message = raw(fixture["message"])
        encoded_message, encoded_signature = dynamic(message), dynamic(expected_signature)
        expected_data = selector("verify(address,bytes,bytes)") + address(m["deployments"]["preparedKey"]["address"])
        expected_data += word(96) + word(96 + len(encoded_message)) + encoded_message + encoded_signature
        check(item["label"] + " fixed public input and expected verdict", item["expectedValid"] is expected_valid
              and raw(item["message"]) == message and raw(item["signature"]) == expected_signature and raw(item["calldata"]) == expected_data)
        trace = item["trace"]
        path = (ROOT / trace["path"]).resolve()
        if not path.is_relative_to(ROOT / ".cache/mldsa-memory-traces"):
            raise ValueError("Wrong raw trace path")
        sha, count = hashlib.sha256(), 0
        with gzip.open(path, "rb") as stream:
            while block := stream.read(65536):
                sha.update(block); count += len(block)
                if count > 536870912:
                    raise ValueError("Trace exceeds 512MiB bound")
        check(item["label"] + " raw trace integrity", sha.hexdigest() == trace["rawResponseSha256"] and count == trace["rawResponseBytes"]
              and hashlib.sha256(path.read_bytes()).hexdigest() == trace["gzipSha256"])
        peak = root_steps = ignored = calls = 0
        metadata = None
        for event, step in trace_events(path):
            if event == "metadata":
                metadata = step; continue
            if step["depth"] != 1:
                ignored += 1; continue
            root_steps += 1
            s = [int(x, 16) for x in reversed(step.get("stack", []))]
            op = step["op"]
            if op in ("CALL", "CALLCODE", "DELEGATECALL", "CREATE", "CREATE2") or op.startswith("LOG"):
                raise ValueError("Unsupported core opcode in second memory formulation: " + op)
            spans = [peak]
            if op in ("MSTORE", "MLOAD", "MSTORE8"):
                spans.append(s[0] + (1 if op == "MSTORE8" else 32))
            for offset, size in regions.get(op, []):
                if s[size]: spans.append(s[offset] + s[size])
            peak = ((max(spans) + 31) // 32) * 32
            if op == "STATICCALL":
                if s[1] != int(m["deployments"]["helper"]["address"], 16):
                    raise ValueError("Unexpected core call target")
                calls += 1
        a = item["analysis"]
        check(item["label"] + " independently rechecked CORE-only memory", peak == a["peakCoreMemoryBytes"] and root_steps == a["rootOpcodeSteps"]
              and ignored == a["ignoredHelperOpcodeSteps"] and calls == a["helperStaticCalls"] and ignored > 0 and calls > 1)
        check(item["label"] + " cryptographic completion", metadata is not None and metadata["failed"] is False
              and raw(metadata["returnValue"]) == word(int(expected_valid)))
        check(item["label"] + " two independent reference verdicts", ML_DSA_44.verify(raw(m["publicKey"]), raw(item["message"]), raw(item["signature"])) == expected_valid
              and c_verify(raw(m["publicKey"]), raw(item["message"]), raw(item["signature"])) == expected_valid)
        receipt = rpc.call("eth_getTransactionReceipt", [item["receipt"]["transactionHash"]])
        tx = rpc.call("eth_getTransactionByHash", [receipt["transactionHash"]])
        block = rpc.call("eth_getBlockByNumber", [receipt["blockNumber"], False])
        check(item["label"] + " actual canonical transaction", receipt["status"] == "0x1" and receipt["blockHash"] == tx["blockHash"] == block["hash"]
              and tx["to"].lower() == m["deployments"]["core"]["address"].lower() and tx["input"] == item["calldata"]
              and int(receipt["gasUsed"], 16) == metadata["gas"])
    report = {"scope": "Actual ML-DSA root-frame memory only; repeated helper frame memory excluded", "checks": checks,
              "mismatches": sum(not c["passed"] for c in checks),
              "limits": ["Core memory is not combined helper+core memory", "Shared streaming reader; separately formulated core opcode accounting",
                         "RPC/trace/compiler are trusted", "Public fixture; no production registration, custody or professional audit claim"]}
    (ROOT / "evidence/mldsa-memory-examined.json").write_text(json.dumps(report, indent=2) + "\n")
    print(f"ML-DSA memory examiner: {len(checks)} checks, {report['mismatches']} mismatches")
    raise SystemExit(bool(report["mismatches"]))


if __name__ == "__main__":
    main()
