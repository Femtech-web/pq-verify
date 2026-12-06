#!/usr/bin/env python3
"""Offline negative controls for FHE source/runtime binding, using public evidence."""
from copy import deepcopy
import json
from pathlib import Path
from unittest.mock import patch

from live import ROOT, raw
from zama import build_runtime


def derive(manifest):
    checks = []
    runtime, _ = build_runtime(manifest, lambda name, ok, *args: checks.append(bool(ok)))
    return runtime, checks


def main():
    manifest = json.loads((ROOT / "evidence/zama-sepolia.json").read_text())
    observed = raw(manifest["runtimeCode"])
    expected, checks = derive(manifest)
    if observed != expected or not all(checks):
        raise ValueError("Valid public evidence/artifacts must pass before testing mutations")
    results = []
    for field in ("viewer", "account"):
        changed = deepcopy(manifest)
        value = bytearray(raw(changed[field]))
        value[-1] ^= 1
        changed[field] = "0x" + value.hex()
        candidate, _ = derive(changed)
        results.append({"mutation": "substituted " + field, "detected": candidate != observed})
    changed_runtime = bytearray(observed)
    changed_runtime[0] ^= 1
    results.append({"mutation": "corrupted deployed runtime", "detected": bytes(changed_runtime) != expected})
    original_read = Path.read_bytes
    target = ROOT / "examples/zama/contracts/ConfidentialCounter.sol"
    def corrupt_source(path):
        content = original_read(path)
        return content + b"\n// unexpected source change\n" if path == target else content
    with patch.object(Path, "read_bytes", corrupt_source):
        _, changed_checks = derive(manifest)
    results.append({"mutation": "local source substitution", "detected": not all(changed_checks)})
    report = {"scope": "offline FHE examiner source/runtime controls; no decryption or RPC security proof",
              "mutants": len(results), "detected": sum(item["detected"] for item in results), "results": results}
    (ROOT / "evidence/zama-examiner-controls.json").write_text(json.dumps(report, indent=2) + "\n")
    print(json.dumps(report))
    raise SystemExit(0 if all(item["detected"] for item in results) else 1)


if __name__ == "__main__":
    main()
