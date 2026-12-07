#!/usr/bin/env python3
"""Recheck streamed memory traces against independent operand accounting and local RPC.

The JSON streaming reader is shared; this implementation does not use the
profiler's extent/summarize functions. Neither is a professional security audit.
"""
import argparse
import gzip
import hashlib
import json
from pathlib import Path
from live import ROOT, Rpc, hx, keccak, raw, selector, word, dynamic
from memory_trace import trace_events
from rfc8554 import verify_lms, verify_hss


def recheck(path):
    """A second formulation: map each opcode's reversed-stack ranges to ends."""
    peak, observed, counts, child_calls = {}, {}, {}, []
    ranged = {
        "KECCAK256": [(0, 1)], "SHA3": [(0, 1)], "RETURN": [(0, 1)], "REVERT": [(0, 1)],
        "CALLDATACOPY": [(0, 2)], "CODECOPY": [(0, 2)], "RETURNDATACOPY": [(0, 2)],
        "EXTCODECOPY": [(1, 3)], "MCOPY": [(0, 2), (1, 2)],
        "STATICCALL": [(2, 3), (4, 5)], "DELEGATECALL": [(2, 3), (4, 5)],
        "CALL": [(3, 4), (5, 6)], "CALLCODE": [(3, 4), (5, 6)],
        "CREATE": [(1, 2)], "CREATE2": [(1, 2)],
    }
    for i in range(5):
        ranged[f"LOG{i}"] = [(0, 1)]
    snapshot_checks = 0
    metadata = None
    for event, step in trace_events(path):
        if event == "metadata":
            metadata = step
            continue
        depth, op = int(step["depth"]), step["op"]
        current = peak.get(depth, 0)
        counts[depth] = counts.get(depth, 0) + 1
        if "memory" in step:
            memory = step["memory"]
            if not isinstance(memory, list) or any(len(w) != 64 for w in memory):
                raise ValueError("Unexpected memory snapshot representation")
            # Snapshots are taken BEFORE the opcode, as independently shown
            # by the known MSTORE control's before/after memory transition.
            if len(memory) * 32 != current:
                raise ValueError("Actual pre-op memory size disagrees with prior executed extents")
            observed[depth] = max(observed.get(depth, 0), len(memory) * 32)
            snapshot_checks += 1
        stack = [int(x, 16) for x in step.get("stack", [])][::-1]
        ends = [current]
        if op in ("MLOAD", "MSTORE", "MSTORE8"):
            ends.append(stack[0] + (1 if op == "MSTORE8" else 32))
        else:
            for offset, size in ranged.get(op, []):
                if stack[size]:
                    ends.append(stack[offset] + stack[size])
        peak[depth] = ((max(ends) + 31) // 32) * 32
        if op in ("CALL", "STATICCALL", "DELEGATECALL", "CALLCODE", "CREATE", "CREATE2"):
            child_calls.append((depth, op, stack[1] if op not in ("CREATE", "CREATE2") else None))
    if metadata is None or metadata.get("failed") is not False:
        raise ValueError("Exceptional or missing trace completion")
    return {"peak": peak, "observed": observed, "counts": counts, "snapshotChecks": snapshot_checks,
            "calls": child_calls, "metadata": metadata}


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--rpc", required=True)
    args = p.parse_args()
    from urllib.parse import urlparse
    if urlparse(args.rpc).hostname not in ("127.0.0.1", "localhost", "::1"):
        raise ValueError("Memory examination is local-only")
    rpc = Rpc(args.rpc)
    document = json.loads((ROOT / "evidence/memory.json").read_text())
    checks = []
    def check(label, passed):
        checks.append({"check": label, "passed": bool(passed)})
    check("actual local chain", int(rpc.call("eth_chainId", []), 16) == 31337)
    for path, digest in {**document["sourceSha256"], **document["fixtureSha256"]}.items():
        check("pinned source/fixture " + path, hashlib.sha256((ROOT / path).read_bytes()).hexdigest() == digest)
    for label, deployment in document["deployments"].items():
        code = raw(rpc.call("eth_getCode", [deployment["address"], "latest"]))
        check(label + " actual runtime hash", code == raw(deployment["runtimeCode"]) and hx(keccak(code)) == deployment["runtimeKeccak256"])
        if deployment["artifact"]:
            a = json.loads((ROOT / deployment["artifact"]).read_text())
            m = a["metadata"]
            check(label + " exact compiler/settings", m["compiler"]["version"].startswith("0.8.28+")
                  and m["settings"]["evmVersion"] == "cancun" and m["settings"]["optimizer"] == {"enabled": True, "runs": 10000}
                  and not m["settings"].get("viaIR", False))
            check(label + " exact artifact runtime", code == raw(a["deployedBytecode"]["object"]))
            for name, meta in m["sources"].items():
                check(label + " compiler source " + name, hx(keccak((ROOT / name).read_bytes())) == meta["keccak256"])
    def trace(item):
        t = item["trace"]
        path = (ROOT / t["path"]).resolve()
        if not path.is_relative_to(ROOT / ".cache/memory-traces"):
            raise ValueError("Unexpected trace location")
        compressed = hashlib.sha256(path.read_bytes()).hexdigest()
        digest, size = hashlib.sha256(), 0
        with gzip.open(path, "rb") as stream:
            while chunk := stream.read(65536):
                digest.update(chunk); size += len(chunk)
                if size > 536870912:
                    raise ValueError("Oversized decompressed trace")
        check(item["label"] + " trace integrity", compressed == t["gzipSha256"] and digest.hexdigest() == t["rawResponseSha256"] and size == t["rawResponseBytes"])
        return recheck(path)
    for item in document["controls"]:
        actual = trace(item)
        for depth, expected in item["expectedPeaksByDepth"].items():
            d = int(depth)
            check(item["label"] + " actual memory calibration depth " + depth,
                  actual["peak"][d] == actual["observed"][d] == expected)
    for item in document["calibrations"]:
        actual = trace(item)
        check(item["label"] + " actual verifier snapshots agree at every opcode",
              actual["snapshotChecks"] > 1000 and actual["peak"][1] == actual["observed"][1] == item["analysis"]["peakBytes"])
    for item in document["cases"]:
        actual = trace(item)
        label = item["label"]
        check(label + " actual root frame peak", actual["peak"] == {1: item["analysis"]["peakBytes"]})
        check(label + " only native SHA256 subcalls", all(depth == 1 and op == "STATICCALL" and to == 2 for depth, op, to in actual["calls"]))
        receipt = rpc.call("eth_getTransactionReceipt", [item["receipt"]["transactionHash"]])
        tx = rpc.call("eth_getTransactionByHash", [receipt["transactionHash"]])
        block = rpc.call("eth_getBlockByNumber", [receipt["blockNumber"], False])
        check(label + " actual canonical mined transaction", receipt["status"] == "0x1" and receipt["blockHash"] == block["hash"] == tx["blockHash"]
              and tx["to"].lower() == item["to"].lower() and raw(tx["input"]) == raw(item["calldata"])
              and item["to"].lower() == document["deployments"][item["runtime"]]["address"].lower())
        check(label + " receipt and traced gas agree", int(receipt["gasUsed"], 16) == actual["metadata"]["gas"])
        check(label + " recorded return matches actual trace", raw(actual["metadata"]["returnValue"]) == raw(item["expectedReturn"]))
        # Recheck cryptographic verdicts independently of the profiler's labels.
        data = raw(item["calldata"])[4:]
        def dynamic_arg(offset_word):
            offset = int.from_bytes(data[offset_word * 32:(offset_word + 1) * 32], "big")
            length = int.from_bytes(data[offset:offset + 32], "big")
            return data[offset + 32:offset + 32 + length]
        key, signature = dynamic_arg(0), dynamic_arg(2)
        message = dynamic_arg(1) if item["runtime"] == "VerifyHarness" else data[32:64]
        valid = (verify_hss if item["runtime"] in ("VerifyHarness", "ERC7913HSSVerifier") else verify_lms)(key, message, signature)
        returned = raw(actual["metadata"]["returnValue"])
        accepted = int.from_bytes(returned, "big") == 0 if item["runtime"] == "VerifyHarness" else returned[:4] == bytes.fromhex("024ad318")
        check(label + " independent cryptographic verdict", valid == accepted)
    report = {"scope": "Local actual-runtime peak EVM memory, streamed trace and snapshot calibration examination",
              "checks": checks, "mismatches": sum(not c["passed"] for c in checks),
              "limits": ["RPC, Anvil trace implementation and local compiler are trusted", "Opcode accounting independently cross-checked; JSON streaming reader shared",
                         "No host-process RAM, Sepolia fork, throughput or professional audit claim"]}
    (ROOT / "evidence/memory-examined.json").write_text(json.dumps(report, indent=2) + "\n")
    print(f"Memory examiner: {len(checks)} checks, {report['mismatches']} mismatches")
    raise SystemExit(bool(report["mismatches"]))


if __name__ == "__main__":
    main()
