#!/usr/bin/env python3
"""Disposable actual ML-DSA core ROOT-frame memory; no live keys or signing."""
import argparse
import hashlib
import importlib.util
import json
from pathlib import Path
import subprocess
import sys
import time

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "examiner"))
from live import address, dynamic, hx, keccak, raw, selector, word
from memory_trace import extent, trace_events

spec = importlib.util.spec_from_file_location("memory_profile", ROOT / "scripts/analysis/memory-profile.py")
profile_io = importlib.util.module_from_spec(spec)
spec.loader.exec_module(profile_io)


def root_profile(path, helper):
    peak = root_steps = child_steps = helper_calls = 0
    metadata = None
    for event, step in trace_events(path):
        if event == "metadata":
            metadata = step
            continue
        if int(step["depth"]) != 1:
            child_steps += 1
            continue
        root_steps += 1
        peak = max(peak, ((extent(step) + 31) // 32) * 32)
        if step["op"] in ("CALL", "CALLCODE", "DELEGATECALL", "CREATE", "CREATE2"):
            raise ValueError("Unsupported core subcall type")
        if step["op"] == "STATICCALL":
            if int(step["stack"][-2], 16) != int(helper, 16):
                raise ValueError("Core called an unexpected helper")
            helper_calls += 1
    if metadata is None or metadata["failed"]:
        raise ValueError("Core trace did not finish normally")
    return {"selectedDepth": 1, "peakCoreMemoryBytes": peak, "rootOpcodeSteps": root_steps,
            "ignoredHelperOpcodeSteps": child_steps, "helperStaticCalls": helper_calls,
            "helperMemoryMeasured": False, "traceMetadata": metadata}


def run(url):
    rpc = profile_io.Rpc(url)
    if int(rpc.call("eth_chainId", []), 16) != 31337:
        raise ValueError("Wrong local ML-DSA memory chain")
    sender = rpc.call("eth_accounts", [])[0]
    directory = ROOT / ".cache/mldsa-memory-traces"
    directory.mkdir(parents=True, exist_ok=True)
    module = ROOT / "algorithms/mldsa44"
    fixture_path = module / "test/vectors/verification.json"
    vector = json.loads(fixture_path.read_text())["derivedCases"][0]
    if vector["label"] != "derived:valid-32-byte-digest" or vector["expected"] is not True:
        raise ValueError("Unexpected ML-DSA memory fixture")
    artifact_path = module / "out/MLDSA44Verifier.sol/MLDSA44Verifier.json"
    artifact = json.loads(artifact_path.read_text())
    meta = artifact["metadata"]
    if not (meta["compiler"]["version"].startswith("0.8.28+") and meta["settings"]["evmVersion"] == "cancun"
            and meta["settings"]["optimizer"] == {"enabled": True, "runs": 10000} and meta["settings"].get("viaIR") is True):
        raise ValueError("Wrong isolated ML-DSA compiler profile")
    for name, source in meta["sources"].items():
        if hx(keccak((module / name).read_bytes())) != source["keccak256"]:
            raise ValueError("ML-DSA compiler source changed: " + name)
    deployments = {}
    def deploy(label, code, runtime):
        receipt = rpc.mined({"from": sender, "data": hx(code), "gas": "0x7a1200"})
        a = receipt["contractAddress"]
        deployed = raw(rpc.call("eth_getCode", [a, receipt["blockNumber"]]))
        if deployed != runtime:
            raise ValueError("Wrong actual runtime for " + label)
        deployments[label] = {"address": a, "receipt": receipt, "runtimeCode": hx(runtime), "runtimeKeccak256": hx(keccak(runtime))}
        return a
    helper_code = raw("0x" + (module / "helpers/f1600_170.hex").read_text().strip())
    if hx(keccak(helper_code)) != "0x4afb4435879cdf8e50474c7aab2bc3a679caed432550ad6dba64f509309a817b":
        raise ValueError("Unpinned Keccak helper")
    helper = deploy("helper", profile_io.creation(helper_code), helper_code)
    blob = raw(vector["preparedBlob"])
    prepared = deploy("preparedKey", profile_io.creation(blob), blob)
    runtime = bytearray(raw(artifact["deployedBytecode"]["object"]))
    refs = artifact["deployedBytecode"]["immutableReferences"]
    if len(refs) != 1:
        raise ValueError("Unexpected core immutable fields")
    for places in refs.values():
        for place in places:
            if place["length"] != 32:
                raise ValueError("Unexpected helper immutable encoding")
            runtime[place["start"]:place["start"] + 32] = address(helper)
    core = deploy("core", raw(artifact["bytecode"]["object"]) + address(helper), bytes(runtime))
    cases = []
    for label, signature, expected in (("valid", raw(vector["signature"]), True),
                                       ("late-invalid-challenge", bytes([raw(vector["signature"])[0] ^ 1]) + raw(vector["signature"])[1:], False)):
        message = raw(vector["message"])
        m, s = dynamic(message), dynamic(signature)
        data = selector("verify(address,bytes,bytes)") + address(prepared) + word(96) + word(96 + len(m)) + m + s
        receipt = rpc.mined({"from": sender, "to": core, "data": hx(data), "gas": "0x3d0900"})
        t = rpc.trace(receipt["transactionHash"], directory / f"{label}.json.gz", max_bytes=536870912)
        analysis = root_profile(ROOT / t["path"], helper)
        if raw(analysis["traceMetadata"]["returnValue"]) != word(int(expected)):
            raise ValueError("Unexpected ML-DSA cryptographic verdict")
        cases.append({"label": label, "expectedValid": expected, "signature": hx(signature), "message": hx(message),
                      "calldata": hx(data), "receipt": receipt, "trace": t, "analysis": analysis})
        print(f"ML-DSA {label}: core peak {analysis['peakCoreMemoryBytes']} bytes; helper steps ignored {analysis['ignoredHelperOpcodeSteps']}; raw trace {t['rawResponseBytes']} bytes", flush=True)
    evidence = {"schemaVersion": 1, "scope": "Actual isolated ML-DSA-44 core ROOT-frame memory only",
                "chainId": 31337, "settings": {"solc": "0.8.28", "evm": "cancun", "optimizerRuns": 10000, "viaIR": True},
                "fixture": str(fixture_path.relative_to(ROOT)), "fixtureSha256": hashlib.sha256(fixture_path.read_bytes()).hexdigest(),
                "publicKey": vector["publicKey"], "deployments": deployments, "cases": cases,
                "sourceSha256": {p: hashlib.sha256((ROOT / p).read_bytes()).hexdigest()
                                 for p in ("scripts/mldsa/mldsa-memory.py", "examiner/memory_trace.py", "scripts/analysis/memory-profile.py", "algorithms/mldsa44/UPSTREAM.json")},
                "limits": ["Core frame at depth 1 only; repeated sibling helper frames are ignored and no helper or total peak is claimed",
                           "512MiB raw trace response limit remains unchanged", "Local public test fixture, no production custody/registration claim",
                           "No public-chain transaction, throughput or professional audit claim", "Pinned raw helper generator provenance remains an upstream limitation"]}
    (ROOT / "evidence/mldsa-memory.json").write_text(json.dumps(evidence, indent=2) + "\n")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--rpc")
    args = parser.parse_args()
    if args.rpc:
        run(args.rpc)
        return
    url = "http://127.0.0.1:8556"
    chain = subprocess.Popen(["anvil", "--host", "127.0.0.1", "--port", "8556", "--chain-id", "31337", "--hardfork", "cancun", "--steps-tracing", "--silent"],
                             cwd=ROOT, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        for _ in range(100):
            if chain.poll() is not None:
                raise RuntimeError("Memory chain failed to start; check port 8556")
            try:
                if profile_io.Rpc(url).call("eth_chainId", []) != "0x7a69":
                    raise RuntimeError("Wrong memory chain")
                break
            except OSError:
                time.sleep(0.1)
        else:
            raise RuntimeError("Memory chain unavailable")
        run(url)
        subprocess.run([str(ROOT / ".cache/mldsa-venv/bin/python"), "examiner/mldsa_memory.py", "--rpc", url], cwd=ROOT, check=True)
    finally:
        chain.terminate()
        chain.wait(timeout=10)


if __name__ == "__main__":
    main()
