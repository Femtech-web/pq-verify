#!/usr/bin/env python3
"""Reproduce independent cryptographic checks; emit JSON, fail on mismatch."""
import argparse
import hashlib
import json
import random
from pathlib import Path
from rfc8554 import verify_lms, verify_hss, signature_length

ROOT = Path(__file__).resolve().parents[1]
PINNED_FIXTURES = {
    "browser-signer/vectors.json": "a8e74be9e350ca2f1df5417bc0b63e122c4b9ebe891196d2e03788f8475b76eb",
    "lmsgo/gas.json": "7c0cc9906c940a2f7f02cb089f14918670f2f43e2793e60d5c3cbc6f6fc8eec4",
    "lmsgo/tall.json": "807c5229577f55310fbe5b050000e20a4d84f3d38d51f89b394308e998d643aa",
    "lmsgo/vectors.json": "9597ed0e1ad7528891e02a0cd01d69c831dfda9e275939ef4cadfdff487bfa2e",
    "rfc8554/vectors.json": "b4847e33e60d28d98ddef0c0c580dd889958b491499421da15bc026df1e99162",
}


def decode(value):
    return bytes.fromhex(value.removeprefix("0x"))


def check_vectors(directory):
    results = []
    hashes = {}
    def check(label, family, key, message, signature, expected):
        verdict = (verify_hss if family == "hss" else verify_lms)(key, message, signature)
        results.append({"label": label, "family": family, "expected": expected,
                        "observed": verdict, "passed": verdict == expected})
    # Pin inputs before checking their self-described verdicts. Missing or
    # replaced corpora must not turn into an empty/substituted success.
    for relative, expected in PINNED_FIXTURES.items():
        path = directory / relative
        if not path.is_file():
            raise ValueError(f"Required fixture missing: {relative}")
        observed = hashlib.sha256(path.read_bytes()).hexdigest()
        if observed != expected:
            raise ValueError(f"Fixture integrity mismatch for {relative}: {observed} != {expected}")
    for path in sorted(directory.rglob("*.json")):
        raw = path.read_bytes()
        document = json.loads(raw)
        hashes[str(path.relative_to(directory))] = hashlib.sha256(raw).hexdigest()
        if path.parent.name == "rfc8554":
            for case in document["cases"]:
                for vector in case["lms"]:
                    values = [decode(vector[k]) for k in ("publicKey", "message", "signature")]
                    check(case["name"] + f" LMS level {vector['level']}", "lms", *values, True)
                vector = case["hss"]
                values = [decode(vector[k]) for k in ("publicKey", "message", "signature")]
                check(case["name"] + " HSS", "hss", *values, True)
                key, message, signature = values
                child_offset = 4 + signature_length(signature[4:])
                wrong_child = bytearray(signature)
                wrong_child[child_offset + 55] ^= 1
                wrong_parent = bytearray(key)
                wrong_parent[12] ^= 1
                wrong_path = bytearray(signature)
                wrong_path[-1] ^= 1
                for suffix, bad_key, bad_message, bad_signature in (
                    ("trailing signature byte", key, message, signature + b"\0"),
                    ("truncated signature", key, message, signature[:-1]),
                    ("trailing key byte", key + b"\0", message, signature),
                    ("changed message", key, message + b"\0", signature),
                    ("max level count", b"\xff" * 4 + key[4:], message, signature),
                    ("max signature count", key, message, b"\xff" * 4 + signature[4:]),
                    ("zero levels", b"\0" * 4 + key[4:], message, signature),
                    ("changed child public key", key, message, bytes(wrong_child)),
                    ("changed parent identifier", bytes(wrong_parent), message, signature),
                    ("changed final Merkle path", key, message, bytes(wrong_path)),
                ):
                    check(case["name"] + " " + suffix, "hss", bad_key, bad_message, bad_signature, False)
        elif "cases" in document:
            for vector in document["cases"]:
                check(path.name + " / " + vector["label"], "lms",
                      *(decode(vector[k]) for k in ("publicKey", "message", "signature")), vector["valid"])
        elif "sets" in document:
            for vector in document["sets"]:
                for index, (digest, signature) in enumerate(zip(vector["digests"], vector["signatures"], strict=True)):
                    key, message, sig = decode(vector["publicKey"]), decode(digest), decode(signature)
                    check(f"gas corpus LMS {vector['lmsType']} OTS {vector['otsType']} index {index}",
                          "lms", key, message, sig, True)
    if not hashes or not results:
        raise ValueError("No supported fixtures found; refusing empty success")
    # Parser negative controls are independent of any fixture expected verdict.
    rng = random.Random(8554)
    for i in range(256):
        key = bytes(rng.getrandbits(8) for _ in range(rng.randrange(0, 65)))
        sig = bytes(rng.getrandbits(8) for _ in range(rng.randrange(0, 100)))
        check(f"parser deterministic random {i}", "lms", key, b"", sig, False)
        check(f"HSS parser deterministic random {i}", "hss", key, b"", sig, False)
    return {"schemaVersion": 1, "scope": "independent RFC8554 cryptographic fixture checks",
            "implementation": "separately written Python stdlib SHA-256 verifier",
            "sources": ["https://www.rfc-editor.org/rfc/rfc8554.html#section-4.6",
                        "https://www.rfc-editor.org/rfc/rfc8554.html#section-5.4.2",
                        "https://www.rfc-editor.org/rfc/rfc8554.html#section-6.3"],
            "implementationSha256": {name: hashlib.sha256((ROOT / "examiner" / name).read_bytes()).hexdigest()
                                     for name in ("rfc8554.py", "check.py")},
            "fixtureSha256": hashes, "checks": len(results),
            "mismatches": sum(not item["passed"] for item in results), "results": results,
            "doesNotProve": ["Solidity execution correctness", "signer state safety", "absence of vulnerabilities",
                             "Sepolia deployment or transaction outcomes", "Zama ciphertext confidentiality",
                             "professional security audit"]}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--vectors", type=Path, default=ROOT / "test/vectors")
    parser.add_argument("--out", type=Path)
    args = parser.parse_args()
    evidence = check_vectors(args.vectors)
    encoded = json.dumps(evidence, indent=2) + "\n"
    if args.out:
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(encoded)
    print(json.dumps({k: evidence[k] for k in ("scope", "checks", "mismatches", "fixtureSha256")}))
    raise SystemExit(bool(evidence["mismatches"]))


if __name__ == "__main__":
    main()
