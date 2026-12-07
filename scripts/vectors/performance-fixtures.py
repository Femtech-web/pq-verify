#!/usr/bin/env python3
"""Create public, canonical-shaped high-work invalid signatures; no secrets/signing.

Search randomizer C for expensive verification hash chains while retaining the
authentic fixture's key/types/index/length. The signature must become invalid;
this measures denial-of-service cost rather than manufacturing valid signatures.
"""
import hashlib
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
PARAMS = {1: (1, 265, 7), 2: (2, 133, 6), 3: (4, 67, 4), 4: (8, 34, 0)}


def chains(public_key, message, signature):
    w, p, ls = PARAMS[int.from_bytes(public_key[4:8], "big")]
    digest = hashlib.sha256(public_key[8:24] + signature[:4] + b"\x81\x81" + signature[8:40] + message).digest()
    mask = (1 << w) - 1
    a = [(int.from_bytes(digest, "big") >> (256 - (i + 1) * w)) & mask for i in range(256 // w)]
    checksum = sum(mask - value for value in a) << ls
    a.extend((checksum >> (16 - (i + 1) * w)) & mask for i in range(p - 256 // w))
    return sum(mask - value for value in a)


def main():
    corpus = json.loads((ROOT / "test/vectors/lmsgo/gas.json").read_text())
    cases = []
    for item in corpus["sets"]:
        key = bytes.fromhex(item["publicKey"][2:])
        message = bytes.fromhex(item["digests"][0][2:])
        original = bytes.fromhex(item["signatures"][0][2:])
        selected, best = original, -1
        for trial in range(4096):
            c = hashlib.sha256(b"pq-verify/high-work-public-control/" + key + trial.to_bytes(4, "big")).digest()
            candidate = original[:8] + c + original[40:]
            cost = chains(key, message, candidate)
            if cost > best:
                selected, best = candidate, cost
        cases.append({
            "lmsType": item["lmsType"], "otsType": item["otsType"],
            "publicKey": item["publicKey"], "digest": item["digests"][0],
            "signature": "0x" + selected.hex(), "chainHashes": best,
            "baselineChainHashes": chains(key, message, original), "searchCandidates": 4096,
        })
    result = {"scope": "Public randomizer search for high-work root-invalid LMS controls; no signing or worst-case proof", "adversarialCases": cases}
    encoded = json.dumps(result, indent=2) + "\n"
    path = ROOT / "test/vectors/performance-adversarial.json"
    import sys
    if "--check" in sys.argv:
        if path.read_text() != encoded:
            raise ValueError("Performance adversarial fixture changed")
        print("Reproduced five public adversarial randomizer-search cases")
    else:
        path.write_text(encoded)
        print(json.dumps([{k: v for k, v in c.items() if k not in ("publicKey", "digest", "signature")} for c in cases]))


if __name__ == "__main__":
    main()
