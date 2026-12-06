#!/usr/bin/env python3
"""Negative controls: published vectors must detect deliberately broken math.

Mutates only an in-memory copy of the independent examiner, never Solidity or
signer files. This checks the sensitivity of these controls, not test coverage
of all possible implementation defects.
"""
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
source = (ROOT / "examiner/rfc8554.py").read_text()
case = json.loads((ROOT / "test/vectors/rfc8554/vectors.json").read_text())["cases"][0]
vector = case["lms"][0]
values = [bytes.fromhex(vector[k].removeprefix("0x")) for k in ("publicKey", "message", "signature")]
mutants = {
    "wrong message domain": ('b"\\x81\\x81"', 'b"\\x80\\x80"'),
    "wrong OTS domain": ('b"\\x80\\x80"', 'b"\\x81\\x81"'),
    "wrong leaf domain": ('b"\\x82\\x82"', 'b"\\x83\\x83"'),
    "wrong internal-node domain": ('b"\\x83\\x83"', 'b"\\x82\\x82"'),
    "checksum omitted": ('checksum.to_bytes(2, "big")', 'bytes(2)'),
    "chain starts one step late": ('range(coefficient(expanded_digest, chain_index, width),',
                                  'range(coefficient(expanded_digest, chain_index, width) + 1,'),
    "Merkle children reversed": ('sibling + node if node_index & 1 else node + sibling',
                                 'node + sibling if node_index & 1 else sibling + node'),
}
results = []
for label, (before, after) in mutants.items():
    if source.count(before) != 1:
        raise RuntimeError(f"mutation target drifted: {label}")
    namespace = {}
    exec(compile(source.replace(before, after), f"<mutant: {label}>", "exec"), namespace)
    observed = namespace["verify_lms"](*values)
    results.append({"mutation": label, "detected": observed is False})
report = {"scope": "independent examiner negative controls", "mutants": len(results),
          "detected": sum(r["detected"] for r in results), "results": results}
print(json.dumps(report, indent=2))
raise SystemExit(report["detected"] != report["mutants"])
