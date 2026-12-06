#!/usr/bin/env python3
"""Read-only examiner for a PQAccount transaction; rejects missing evidence.

Uses a separately written ABI/EIP-712 encoder, Python's independent LMS
verifier, and cast only for Ethereum Keccak-256 (hashlib.sha3_256 is different).
No private keys, signing, or transaction submission are supported.
"""
import argparse
import json
import os
import subprocess
import urllib.error
import urllib.request
from pathlib import Path
from rfc8554 import verify_lms

ROOT = Path(__file__).resolve().parents[1]


def raw(value):
    if not isinstance(value, str) or not value.startswith("0x"):
        raise ValueError("expected 0x-prefixed hex bytes")
    return bytes.fromhex(value[2:])


def hx(value):
    return "0x" + value.hex()


def word(value):
    return int(value).to_bytes(32, "big")


def address(value):
    data = raw(value)
    if len(data) != 20:
        raise ValueError("address must be 20 bytes")
    return bytes(12) + data


def keccak(data):
    # A primitive only; project ABI/digest/signature libraries are not imported.
    return raw(subprocess.check_output(["cast", "keccak", hx(data)], text=True).strip())


def selector(name):
    return keccak(name.encode())[:4]


def dynamic(data):
    return word(len(data)) + data + bytes((-len(data)) % 32)


def digest_of(m):
    signer = keccak(raw(m["verifier"]) + raw(m["publicKey"]))
    domain = keccak(b"".join((
        keccak(b"EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)"),
        keccak(b"PQAccount"), keccak(b"1"), word(m["chainId"]), address(m["account"]))))
    action = keccak(b"".join((
        keccak(b"Call(address target,uint256 value,bytes32 dataHash,uint256 nonce,uint256 deadline,bytes32 signerHash,uint256 signerEpoch)"),
        address(m["target"]), word(m["value"]), keccak(raw(m["data"])),
        word(m["nonce"]), word(m["deadline"]), signer, word(m["signerEpoch"]))))
    return keccak(b"\x19\x01" + domain + action)


def execute_calldata(m):
    data, signature = dynamic(raw(m["data"])), dynamic(raw(m["signature"]))
    return selector("execute(address,uint256,bytes,uint256,uint256,bytes)") + b"".join((
        address(m["target"]), word(m["value"]), word(6 * 32), word(m["nonce"]),
        word(m["deadline"]), word(6 * 32 + len(data)), data, signature))


class RpcError(Exception):
    def __init__(self, error):
        super().__init__(error.get("message", "JSON-RPC error"))
        self.error = error


class Rpc:
    def __init__(self, url):
        if not url or not url.startswith(("https://", "http://")):
            raise ValueError("set an HTTP(S) RPC URL through --rpc-env")
        self.url = url
        self.sequence = 0

    def call(self, method, params):
        self.sequence += 1
        request = urllib.request.Request(self.url,
            data=json.dumps({"jsonrpc": "2.0", "id": self.sequence, "method": method, "params": params}).encode(),
            headers={"Content-Type": "application/json"})
        try:
            response = urllib.request.urlopen(request, timeout=30)
        except urllib.error.HTTPError as error:
            response = error
        document = json.load(response)
        if "error" in document:
            raise RpcError(document["error"])
        if "result" not in document:
            raise ValueError("malformed RPC response")
        return document["result"]


def examine_runtime(m, rpc, block_tag, check):
    """Match canonical demo runtimes, including their reviewed immutables.

    Compiler artifacts and the local compiler are trusted. Metadata source
    hashes are independently compared with the actual local source bytes.
    """
    contracts = [("ERC7913LMSVerifier", m["verifier"], None),
                 ("PQAccount", m["account"], None)]
    deployment = m.get("deployment", {})
    if "ProtectedCounter" in deployment:
        contracts.append(("ProtectedCounter", deployment["ProtectedCounter"]["address"], address(m["account"])))
    for name, deployed_address, immutable in contracts:
        artifact = json.loads((ROOT / "out" / (name + ".sol") / (name + ".json")).read_text())
        metadata = artifact["metadata"]
        for source_name, entry in metadata["sources"].items():
            source_path = (ROOT / source_name).resolve()
            if not source_path.is_relative_to(ROOT / "contracts"):
                raise ValueError("Unexpected source path in compiler artifact")
            observed_hash = hx(keccak(source_path.read_bytes()))
            check(name + " source hash: " + source_name, observed_hash.lower() == entry["keccak256"].lower(), observed_hash)
        settings = metadata["settings"]
        check(name + " compiler settings", metadata["compiler"]["version"].startswith("0.8.28+")
              and settings["evmVersion"] == "cancun" and settings["optimizer"] == {"enabled": True, "runs": 10000})
        deployed = artifact["deployedBytecode"]
        expected = bytearray(raw(deployed["object"]))
        references = deployed.get("immutableReferences", {})
        if name == "PQAccount":
            immutable = raw(rpc.call("eth_call", [{"to": deployed_address, "data": hx(selector("maxValue()"))}, block_tag]))
        if immutable is None:
            if references:
                raise ValueError("Unexpected verifier immutable references")
        else:
            if len(immutable) != 32 or len(references) != 1:
                raise ValueError("Unexpected account/counter immutable layout")
            for locations in references.values():
                for location in locations:
                    start, length = location["start"], location["length"]
                    if length != 32 or start < 0 or start + length > len(expected):
                        raise ValueError("Invalid immutable patch location")
                    expected[start:start + length] = immutable
        observed = raw(rpc.call("eth_getCode", [deployed_address, block_tag]))
        check(name + " deployed runtime equals local artifact", observed == bytes(expected),
              {"deployedKeccak256": hx(keccak(observed)), "artifactKeccak256": hx(keccak(bytes(expected)))})


def examine(m, rpc, require_sepolia=False, check_runtime=False):
    checks = []
    def check(name, condition, observed=None):
        checks.append({"check": name, "passed": bool(condition), "observed": observed})
    chain_id = int(rpc.call("eth_chainId", []), 16)
    check("RPC chain matches manifest", chain_id == int(m["chainId"]), chain_id)
    if require_sepolia:
        check("Ethereum Sepolia chain ID", chain_id == 11155111, chain_id)
    digest = digest_of(m)
    check("independent EIP-712 digest matches", digest == raw(m["digest"]), hx(digest))
    check("independent LMS signature verification", verify_lms(raw(m["publicKey"]), digest, raw(m["signature"])))
    tx_hash = m["transactionHash"]
    receipt = rpc.call("eth_getTransactionReceipt", [tx_hash])
    transaction = rpc.call("eth_getTransactionByHash", [tx_hash])
    if receipt is None or transaction is None:
        raise ValueError("transaction or mined receipt missing; no success evidence")
    block_number = int(receipt["blockNumber"], 16)
    block = rpc.call("eth_getBlockByNumber", [hex(block_number), False])
    prior_block = hex(block_number - 1)
    at_block = hex(block_number)
    check("canonical receipt block", block["hash"] == receipt["blockHash"], receipt["blockHash"])
    check("receipt succeeded", int(receipt["status"], 16) == 1, receipt["status"])
    check("transaction sent to account", transaction["to"].lower() == m["account"].lower(), transaction["to"])
    check("transaction input exactly bound", raw(transaction["input"]) == execute_calldata(m))
    check("outer transaction sends no extra value", int(transaction["value"], 16) == 0, transaction["value"])
    check("deadline valid at mined block", int(block["timestamp"], 16) <= int(m["deadline"]), int(block["timestamp"], 16))
    is_rotation = (m["target"].lower() == m["account"].lower()
                   and raw(m["data"]).startswith(selector("rotateSigner(address,bytes)")))
    epoch_after = int(m["signerEpoch"]) + int(is_rotation)
    for label, contract, call_data, expected, block_tag in (
        ("authorized verifier before action", m["account"], hx(selector("verifier()")), hx(address(m["verifier"])), prior_block),
        ("signer epoch before action", m["account"], hx(selector("signerEpoch()")), hx(word(m["signerEpoch"])), prior_block),
        ("signer epoch after action", m["account"], hx(selector("signerEpoch()")), hx(word(epoch_after)), at_block),
        ("account nonce before action", m["account"], hx(selector("nonce()")), hx(word(m["nonce"])), prior_block),
        ("account nonce after action", m["account"], hx(selector("nonce()")), hx(word(int(m["nonce"]) + 1)), at_block),
        ("target state before action", m["target"], m["expected"]["getter"], m["expected"]["before"], prior_block),
        ("target state after action", m["target"], m["expected"]["getter"], m["expected"]["after"], at_block),
    ):
        observed = rpc.call("eth_call", [{"to": contract, "data": call_data}, block_tag])
        check(label, raw(observed) == raw(expected), observed)
    if raw(m["expected"]["before"]) == raw(m["expected"]["after"]):
        check("observable target state changes", False)
    else:
        check("observable target state changes", True)
    # Public key getter returns a single ABI dynamic bytes result.
    observed = raw(rpc.call("eth_call", [{"to": m["account"], "data": hx(selector("publicKey()"))}, prior_block]))
    offset = int.from_bytes(observed[:32], "big")
    size = int.from_bytes(observed[offset:offset + 32], "big")
    key = observed[offset + 32:offset + 32 + size]
    check("authorized public key before action", key == raw(m["publicKey"]), hx(key))
    # Derive the critical refusals ourselves rather than trust labels supplied
    # by a UI or manifest. The modified actions use the original signature.
    rejections = [{"name": "replay", "at": "after",
                   "call": {"to": m["account"], "data": hx(execute_calldata(m))},
                   "expectedError": hx(selector("InvalidNonce()"))}]
    for label, field, replacement in (
        ("modified calldata", "data", hx(raw(m["data"]) + b"\0")),
        ("modified target", "target", "0x" + (int.from_bytes(raw(m["target"]), "big") ^ 1).to_bytes(20, "big").hex()),
        ("modified deadline", "deadline", str(int(m["deadline"]) + (1 if int(m["deadline"]) < 2**256 - 1 else -1))),
    ):
        changed = dict(m)
        changed[field] = replacement
        rejections.append({"name": label, "at": "before",
                           "call": {"to": m["account"], "data": hx(execute_calldata(changed))},
                           "expectedError": hx(selector("InvalidSignature()"))})
    rejections.extend(m.get("rejections", []))
    for refusal in rejections:
        block_tag = at_block if refusal.get("at", "after") == "after" else prior_block
        try:
            observed = rpc.call("eth_call", [refusal["call"], block_tag])
            check("eth_call refusal: " + refusal["name"], False, observed)
        except RpcError as error:
            data = error.error.get("data")
            # Provider-specific nested errors require explicit support; no
            # generic RPC/network failure is treated as an authorization refusal.
            if isinstance(data, dict):
                data = data.get("data")
            matches = isinstance(data, str) and data.startswith(refusal["expectedError"])
            check("eth_call refusal: " + refusal["name"], matches, data)
    if check_runtime:
        examine_runtime(m, rpc, at_block, check)
    return {"schemaVersion": 1, "scope": "independent transaction, digest, signature and state examination",
            "runtimeChecked": check_runtime,
            "chainId": chain_id, "transactionHash": tx_hash, "blockNumber": block_number,
            "gasUsed": str(int(receipt["gasUsed"], 16)), "checks": checks,
            "mismatches": sum(not item["passed"] for item in checks),
            "limits": ["RPC provider and canonical-chain data are trusted; this is not a light client",
                       "Before/after checks require one relevant operation per examined block",
                       "eth_call refusals are simulations, not mined refusal receipts",
                       "Runtime/source checks bind local artifacts and source hashes only; compiler/build integrity is trusted" if check_runtime else "Runtime bytecode/source equivalence was not requested",
                       "LMS signer state, unseen signatures, Zama confidentiality and professional audit are not proved"]}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("manifest", type=Path)
    parser.add_argument("--rpc-env", default="SEPOLIA_RPC_URL")
    parser.add_argument("--require-sepolia", action="store_true")
    parser.add_argument("--check-runtime", action="store_true", help="compare canonical demo runtimes with local Forge artifacts and source hashes")
    parser.add_argument("--out", type=Path)
    args = parser.parse_args()
    report = examine(json.loads(args.manifest.read_text()), Rpc(os.environ.get(args.rpc_env)), args.require_sepolia, args.check_runtime)
    encoded = json.dumps(report, indent=2) + "\n"
    if args.out:
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(encoded)
    print(encoded)
    raise SystemExit(bool(report["mismatches"]))


if __name__ == "__main__":
    main()
