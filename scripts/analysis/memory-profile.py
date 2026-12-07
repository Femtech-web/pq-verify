#!/usr/bin/env python3
"""Profile actual deployed local verifier frames with bounded streamed traces."""
import argparse
import gzip
import hashlib
import json
import subprocess
import sys
import time
import urllib.request
from pathlib import Path
from urllib.parse import urlparse

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "examiner"))
from live import dynamic, hx, keccak, raw, selector, word
from memory_trace import summarize


class Rpc:
    def __init__(self, url):
        if urlparse(url).hostname not in ("127.0.0.1", "localhost", "::1"):
            raise ValueError("Memory profiling requires a disposable loopback chain")
        self.url = url

    def request(self, method, params):
        request = urllib.request.Request(self.url, data=json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": params}).encode(), headers={"Content-Type": "application/json"})
        return urllib.request.urlopen(request, timeout=120)

    def call(self, method, params):
        with self.request(method, params) as stream:
            doc = json.load(stream)
        if "error" in doc:
            raise ValueError(str(doc["error"]))
        return doc["result"]

    def mined(self, transaction):
        tx = self.call("eth_sendTransaction", [transaction])
        until = time.monotonic() + 30
        while time.monotonic() < until:
            receipt = self.call("eth_getTransactionReceipt", [tx])
            if receipt:
                if receipt["status"] != "0x1":
                    raise ValueError("Local profiling transaction reverted")
                return receipt
            time.sleep(0.1)
        raise ValueError("Local memory transaction was not mined")

    def trace(self, tx, path, memory=False, max_bytes=536870912):
        options = {"enableMemory": memory, "disableStack": False, "disableStorage": True}
        digest = hashlib.sha256()
        count = 0
        with self.request("debug_traceTransaction", [tx, options]) as response, path.open("wb") as output:
            with gzip.GzipFile(fileobj=output, mode="wb", filename="", mtime=0) as compressed:
                while chunk := response.read(65536):
                    count += len(chunk)
                    if count > max_bytes:
                        raise ValueError("Trace exceeds configured byte budget")
                    digest.update(chunk)
                    compressed.write(chunk)
        return {"path": str(path.relative_to(ROOT)), "rawResponseBytes": count,
                "rawResponseSha256": digest.hexdigest(), "gzipBytes": path.stat().st_size,
                "gzipSha256": hashlib.sha256(path.read_bytes()).hexdigest(), "options": options}


def creation(runtime):
    return bytes.fromhex("61") + len(runtime).to_bytes(2, "big") + bytes.fromhex("600e60003961") + len(runtime).to_bytes(2, "big") + bytes.fromhex("6000f3") + runtime


def call_data(key, digest, signature):
    k, s = dynamic(key), dynamic(signature)
    return selector("verify(bytes,bytes32,bytes)") + word(96) + digest + word(96 + len(k)) + k + s


def raw_hss(key, message, signature):
    k, m, s = dynamic(key), dynamic(message), dynamic(signature)
    return selector("hss(bytes,bytes,bytes)") + word(96) + word(96 + len(k)) + word(96 + len(k) + len(m)) + k + m + s


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--rpc", default="http://127.0.0.1:8553")
    p.add_argument("--inspect-control", action="store_true")
    args = p.parse_args()
    rpc = Rpc(args.rpc)
    if int(rpc.call("eth_chainId", []), 16) != 31337:
        raise ValueError("Wrong local profiling chain")
    sender = rpc.call("eth_accounts", [])[0]
    trace_dir = ROOT / ".cache/memory-traces"
    trace_dir.mkdir(parents=True, exist_ok=True)
    deployments = {}
    def deploy(label, init, expected_runtime, artifact=None):
        receipt = rpc.mined({"from": sender, "data": hx(init), "gas": "0x7a1200"})
        address = receipt["contractAddress"]
        code = raw(rpc.call("eth_getCode", [address, receipt["blockNumber"]]))
        if code != expected_runtime:
            raise ValueError("Actual deployed runtime differs: " + label)
        deployments[label] = {"address": address, "receipt": receipt, "runtimeCode": hx(code),
                              "runtimeKeccak256": hx(keccak(code)), "artifact": artifact}
        return address
    def fixture_contract(name):
        path = ROOT / f"out/{name}.sol/{name}.json"
        artifact = json.loads(path.read_text())
        meta = artifact["metadata"]
        if not (meta["compiler"]["version"].startswith("0.8.28+") and meta["settings"]["evmVersion"] == "cancun"
                and meta["settings"]["optimizer"] == {"enabled": True, "runs": 10000} and not meta["settings"].get("viaIR", False)):
            raise ValueError("Unexpected compiler/settings for " + name)
        if artifact["deployedBytecode"].get("immutableReferences"):
            raise ValueError("Profiler does not patch unknown immutables")
        for source, expected in meta["sources"].items():
            if hx(keccak((ROOT / source).read_bytes())) != expected["keccak256"]:
                raise ValueError("Compiler source does not match: " + source)
        return deploy(name, raw(artifact["bytecode"]["object"]), raw(artifact["deployedBytecode"]["object"]), str(path.relative_to(ROOT)))
    controls = []
    def control(label, address, expected_peaks):
        receipt = rpc.mined({"from": sender, "to": address, "gas": "0x7a120"})
        trace = rpc.trace(receipt["transactionHash"], trace_dir / f"{label}.json.gz", memory=True)
        analysis = summarize(ROOT / trace["path"])
        for depth, peak in expected_peaks.items():
            frame = analysis["framesByDepth"][depth]
            if frame["derivedPeakBytes"] != peak or frame["snapshotPeakBytes"] != peak:
                raise ValueError("Known memory control failed: " + label)
        controls.append({"label": label, "receipt": receipt, "trace": trace, "analysis": analysis, "expectedPeaksByDepth": expected_peaks})

    child_code = bytes.fromhex("6001611000526020611000f3")
    child = deploy("known-child", creation(child_code), child_code)
    control("known-child-4128", child, {1: 4128})
    parent_code = bytes.fromhex("6001618000526020600060006000600073") + raw(child) + bytes.fromhex("620493e0f15060206000f3")
    parent = deploy("known-parent", creation(parent_code), parent_code)
    control("caller-32800-child-4128", parent, {1: 32800, 2: 4128})
    zero_code = bytes.fromhex("600061ffff61fff05e60006000f3")
    zero = deploy("zero-copy", creation(zero_code), zero_code)
    control("zero-length-mcopy-no-expansion", zero, {1: 0})
    source_code = bytes.fromhex("602061100060005e60206000f3")
    source = deploy("mcopy-source", creation(source_code), source_code)
    control("mcopy-source-expands-to-4128", source, {1: 4128})
    static_code = bytes.fromhex("6020611000600060006002620493e0fa506020611000f3")
    static = deploy("staticcall-output", creation(static_code), static_code)
    control("staticcall-output-expands-to-4128", static, {1: 4128})
    if args.inspect_control:
        print(json.dumps(controls, indent=2))
        return
    lms = fixture_contract("ERC7913LMSVerifier")
    hss = fixture_contract("ERC7913HSSVerifier")
    harness = fixture_contract("VerifyHarness")
    corpus = json.loads((ROOT / "test/vectors/lmsgo/gas.json").read_text())["sets"]
    cases = []
    magic = bytes.fromhex("024ad318") + bytes(28)
    invalid = bytes.fromhex("ffffffff") + bytes(28)
    for index in (1, 2, 3):
        s = corpus[index]
        k, d, sig = raw(s["publicKey"]), raw(s["digests"][0]), raw(s["signatures"][0])
        label = f"lms-h10-w{[0, 1, 2, 4, 8][s['otsType']]}"
        cases.append((label + "-valid", "ERC7913LMSVerifier", lms, call_data(k, d, sig), magic))
        if index == 2:
            cases.append((label + "-early-malformed", "ERC7913LMSVerifier", lms, call_data(k, d, b"\0" * 5), invalid))
            bad = bytearray(sig); bad[-1] ^= 1
            cases.append((label + "-late-invalid", "ERC7913LMSVerifier", lms, call_data(k, d, bytes(bad)), invalid))
            cases.append(("hss-level1-h10-w4-valid", "ERC7913HSSVerifier", hss, call_data(word(1)[-4:] + k, d, bytes(4) + sig), magic))
    official = json.loads((ROOT / "test/vectors/rfc8554/vectors.json").read_text())["cases"][1]["hss"]
    k, m, sig = (raw(official[field]) for field in ("publicKey", "message", "signature"))
    cases.append(("hss-level2-rfc-case2-valid", "VerifyHarness", harness, raw_hss(k, m, sig), word(0)))
    cases.append(("hss-level2-rfc-case2-early-malformed", "VerifyHarness", harness, raw_hss(k, m, b"\0"), word(4)))
    bad = bytearray(sig); bad[-1] ^= 1
    cases.append(("hss-level2-rfc-case2-late-invalid", "VerifyHarness", harness, raw_hss(k, m, bytes(bad)), word(8)))
    results = []
    calibrations = []
    for label, runtime, address, data, expected in cases:
        receipt = rpc.mined({"from": sender, "to": address, "data": hx(data), "gas": "0x7a1200"})
        trace = rpc.trace(receipt["transactionHash"], trace_dir / f"{label}.json.gz")
        analysis = summarize(ROOT / trace["path"])
        if raw(analysis["traceMetadata"]["returnValue"]) != expected:
            raise ValueError("Wrong cryptographic verdict in memory case: " + label)
        if set(analysis["framesByDepth"]) != {1}:
            raise ValueError("Unexpected child EVM frame; attribution needs review")
        results.append({"label": label, "runtime": runtime, "to": address, "calldata": hx(data),
                        "expectedReturn": hx(expected), "receipt": receipt, "trace": trace, "analysis": analysis})
        print(f"{label}: peak={analysis['peakBytes']} bytes; steps={analysis['totalSteps']}; streamed={trace['rawResponseBytes']} bytes", flush=True)
        if label == "lms-h10-w4-valid":
            actual = rpc.trace(receipt["transactionHash"], trace_dir / "lms-h10-w4-actual-snapshots.json.gz", memory=True)
            observed = summarize(ROOT / actual["path"])
            frame = observed["framesByDepth"][1]
            if frame["derivedPeakBytes"] != frame["snapshotPeakBytes"] or observed["peakBytes"] != analysis["peakBytes"]:
                raise ValueError("Actual verifier memory snapshots disagree with executed-operand accounting")
            calibrations.append({"label": label, "trace": actual, "analysis": observed,
                                 "transactionHash": receipt["transactionHash"]})
    summary = {"schemaVersion": 1, "network": "disposable-local-anvil", "chainId": 31337,
               "anvilVersion": subprocess.check_output(["anvil", "--version"], text=True).strip(),
               "settings": {"solc": "0.8.28", "evm": "cancun", "optimizerRuns": 10000, "viaIR": False},
               "method": "Executed geth-style stack operands, memory/storage snapshots disabled; highest touched byte per root verifier frame rounded to 32 bytes; calibrated against actual snapshot arrays and nested controls",
               "deployments": deployments, "controls": controls, "calibrations": calibrations, "cases": results,
               "sourceSha256": {name: hashlib.sha256((ROOT / name).read_bytes()).hexdigest()
                                for name in ("scripts/analysis/memory-profile.py", "examiner/memory_trace.py")},
               "fixtureSha256": {name: hashlib.sha256((ROOT / name).read_bytes()).hexdigest()
                                 for name in ("test/vectors/lmsgo/gas.json", "test/vectors/rfc8554/vectors.json")},
               "limits": ["Local Cancun transactions only, not a Sepolia memory/gas claim", "No private keys, signer calls or secret inputs",
                          "Depth-only attribution is used because verifier cases have one EVM frame and controls exactly one child; arbitrary sibling-frame aggregation is unsupported",
                          "Host traces streamed with a 512MiB raw-response and 2MiB individual-record bound; compressed raw traces live in ignored .cache and are hash-bound",
                          "No throughput, professional audit or host-process peak-RAM claim"]}
    (ROOT / "evidence/memory.json").write_text(json.dumps(summary, indent=2) + "\n")


if __name__ == "__main__":
    main()
