#!/usr/bin/env python3
"""Read-only public examination of the isolated FHE demonstration.

Reuses the separate RFC8554 examiner, not the TypeScript/FHE signing client.
It proves public authorization/state/ACL observations, not encrypted plaintext.
"""
import argparse
import hashlib
import json
import os
import sys
from pathlib import Path

from live import (Rpc, RpcError, ROOT, address, digest_of, examine, examine_runtime, execute_calldata,
                  hx, keccak, raw, read_rpc_env_file, revert_data, selector, word)
from rfc8554 import verify_lms


def action_manifest(result):
    action = dict(result["authorization"])
    action["transactionHash"] = result["receipts"]["AuthorizedEncryptedIncrement"]["transactionHash"]
    action["expected"] = {"getter": hx(selector("encryptedCount()")),
                          "before": hx(bytes(32)), "after": result["encryptedHandle"]}
    return action


def build_runtime(result, check):
    project = ROOT / "examples/zama"
    debug = project / "artifacts/contracts/ConfidentialCounter.sol/ConfidentialCounter.dbg.json"
    build = json.loads((debug.parent / json.loads(debug.read_text())["buildInfo"]).resolve().read_text())
    contract = build["output"]["contracts"]["contracts/ConfidentialCounter.sol"]["ConfidentialCounter"]
    metadata = json.loads(contract["metadata"])
    settings = build["input"]["settings"]
    check("FHE compiler/settings", build["solcVersion"] == "0.8.27"
          and settings["evmVersion"] == "cancun" and settings["optimizer"]["enabled"]
          and settings["optimizer"]["runs"] == 800)
    for name, source in build["input"]["sources"].items():
        path = project / (name if name.startswith("contracts/") else "node_modules/" + name)
        content = path.read_bytes()
        # Hardhat normalizes these two imports in its ZamaConfig entry point.
        # Permit only the exact known rewrites; every other source byte is checked.
        if name == "@fhevm/solidity/config/ZamaConfig.sol":
            content = content.replace(b'from "../lib/FHE.sol";', b'from "@fhevm/solidity/lib/FHE.sol";')
            content = content.replace(b'from "../lib/Impl.sol";', b'from "@fhevm/solidity/lib/Impl.sol";')
        check("FHE build input matches normalized local source: " + name, content == source["content"].encode())
        check("FHE compiler source hash: " + name, hx(keccak(content)) == metadata["sources"][name]["keccak256"])
    for name, expected in result["sourceSha256"].items():
        check("FHE operator source hash: " + name,
              hashlib.sha256((project / name).read_bytes()).hexdigest() == expected)
    ids = {}
    def walk(node):
        if isinstance(node, dict):
            if node.get("nodeType") == "VariableDeclaration" and node.get("mutability") == "immutable":
                ids[str(node["id"])] = node["name"]
            for value in node.values():
                walk(value)
        elif isinstance(node, list):
            for value in node:
                walk(value)
    for source in build["output"]["sources"].values():
        walk(source["ast"])
    deployed = contract["evm"]["deployedBytecode"]
    expected = bytearray.fromhex(deployed["object"])
    values = {"pqAccount": address(result["account"]), "viewer": address(result["viewer"])}
    seen = set()
    for ident, references in deployed["immutableReferences"].items():
        name = ids.get(ident)
        if name not in values:
            raise ValueError("Unsupported FHE immutable; examiner requires explicit support")
        seen.add(name)
        for reference in references:
            if reference["length"] != 32:
                raise ValueError("Unexpected immutable encoding")
            expected[reference["start"]:reference["start"] + 32] = values[name]
    check("FHE known immutable bindings", seen == set(values))
    return bytes(expected), bytes.fromhex(contract["evm"]["bytecode"]["object"])


def inspect(result, rpc):
    m = action_manifest(result)
    report = examine(m, rpc, require_sepolia=True, check_runtime=False)
    checks = report["checks"]
    def check(name, condition, observed=None):
        checks.append({"check": name, "passed": bool(condition), "observed": observed})
    receipt = rpc.call("eth_getTransactionReceipt", [m["transactionHash"]])
    block = hex(int(receipt["blockNumber"], 16))
    prior = hex(int(block, 16) - 1)
    counter = result["counter"]
    check("FHE signed target is isolated counter", m["target"].lower() == counter.lower())
    check("FHE account matches signed account", m["account"].lower() == result["account"].lower())
    call = raw(m["data"])
    if len(call) < 100 or call[:4] != selector("increment(bytes32,bytes)"):
        raise ValueError("Not a canonical confidential increment")
    handle = call[4:36]
    proof_offset = int.from_bytes(call[36:68], "big")
    proof_length = int.from_bytes(call[4 + proof_offset:36 + proof_offset], "big")
    proof = call[36 + proof_offset:36 + proof_offset + proof_length]
    canonical = selector("increment(bytes32,bytes)") + handle + word(64) + word(len(proof)) + proof + bytes((-len(proof)) % 32)
    check("FHE canonical handle/proof encoding", call == canonical)
    check("FHE proof is nonempty", bool(proof))
    for name, function, args, expected, at in (
        ("FHE account immutable", "pqAccount()", b"", address(result["account"]), block),
        ("FHE viewer immutable", "viewer()", b"", address(result["viewer"]), block),
        ("FHE viewer ACL granted", "canDecrypt(address)", address(result["viewer"]), word(1), block),
        ("FHE relayer ACL denied", "canDecrypt(address)", address(result["relayer"]), word(0), block),
        ("FHE account has no viewer grant", "canDecrypt(address)", address(result["account"]), word(0), block),
        ("FHE contract retains ciphertext ACL", "canDecrypt(address)", address(counter), word(1), block),
        ("FHE input unconsumed before action", "consumedInputs(bytes32)", handle, word(0), prior),
        ("FHE input consumed after action", "consumedInputs(bytes32)", handle, word(1), block),
    ):
        observed = rpc.call("eth_call", [{"to": counter, "data": hx(selector(function) + args)}, at])
        check(name, raw(observed) == expected, observed)
    check("FHE viewer separate from relayer", result["viewer"].lower() != result["relayer"].lower())
    # Pinned FHEVM 0.11.1 Sepolia configuration; separate from per-user ACL grants.
    acl = "0xf0Ffdc93b7E186bC2f8CB3dAA75D86d1930A433D"
    public_flag = rpc.call("eth_call", [{"to": acl, "data": hx(selector("isAllowedForDecryption(bytes32)")
                                                                               + raw(result["encryptedHandle"]))}, block])
    check("FHE output is not publicly decryptable", raw(public_flag) == word(0), public_flag)
    check("FHE recorded ACL snapshot agrees", result["acl"]["viewer"] is True
          and result["acl"]["relayer"] is False and int(result["acl"]["blockNumber"]) == int(block, 16))
    deployment = rpc.call("eth_getTransactionReceipt", [result["receipts"]["ConfidentialCounterDeployment"]["transactionHash"]])
    deployment_block = rpc.call("eth_getBlockByNumber", [deployment["blockNumber"], False])
    check("FHE deployment canonical/successful", deployment["status"] == "0x1"
          and deployment_block["hash"] == deployment["blockHash"]
          and deployment["contractAddress"].lower() == counter.lower())
    runtime = raw(rpc.call("eth_getCode", [counter, block]))
    expected_runtime, creation_code = build_runtime(result, check)
    check("FHE exact compiled runtime", runtime == expected_runtime, hx(keccak(runtime)))
    check("FHE runtime equals recorded public bytes", runtime == raw(result["runtimeCode"]))
    deployment_tx = rpc.call("eth_getTransactionByHash", [deployment["transactionHash"]])
    check("FHE exact compiled constructor and arguments", raw(deployment_tx["input"]) == creation_code
          + address(result["account"]) + address(result["viewer"]))
    check("FHE direct zero-value deployment by relayer", deployment_tx["to"] is None
          and int(deployment_tx["value"], 16) == 0
          and deployment_tx["from"].lower() == result["relayer"].lower())
    original = json.loads((ROOT / "evidence/sepolia.json").read_text())
    check("FHE reuses original account and verifier", original["account"].lower() == m["account"].lower()
          and original["verifier"].lower() == m["verifier"].lower())
    examine_runtime(original, rpc, block, check)

    derived = {}
    changed = dict(m, data=hx(raw(m["data"]) + b"\0"))
    mutated = bytearray(raw(m["signature"]))
    mutated[50] ^= 1
    derived["direct-relayer-call"] = (counter, raw(m["data"]), selector("OnlyPQAccount()"))
    derived["modified-calldata"] = (m["account"], execute_calldata(changed), selector("InvalidSignature()"))
    derived["invalid-lms-signature"] = (m["account"], execute_calldata(dict(m, signature=hx(mutated))), selector("InvalidSignature()"))
    derived["replayed-authorization"] = (m["account"], execute_calldata(m), selector("InvalidNonce()"))
    for label, field in (("reused-ciphertext-fresh-authorization", "reusedInputAuthorization"),
                         ("proof-bound-to-relayer", "wrongCallerAuthorization")):
        other = result[field]
        check("FHE negative action independently signed: " + label,
              digest_of(other) == raw(other["digest"]) and verify_lms(raw(other["publicKey"]), digest_of(other), raw(other["signature"]))
              and int(other["nonce"]) == int(m["nonce"]) + 1
              and other["target"].lower() == counter.lower()
              and other["account"].lower() == m["account"].lower())
        if field == "reusedInputAuthorization":
            check("FHE reuse attempt carries original input", raw(other["data"]) == raw(m["data"]))
        derived[label] = (m["account"], execute_calldata(other), selector("ExecutionFailed(bytes)"))
    seen = set()
    for refusal in result["negatives"]:
        name = refusal["name"]
        if name not in derived:
            raise ValueError("Unsupported FHE refusal")
        target, data, error = derived[name]
        check("FHE refusal request derived independently: " + name,
              refusal["to"].lower() == target.lower() and raw(refusal["data"]) == data
              and refusal["from"].lower() == result["relayer"].lower()
              and refusal["method"] == "eth_call" and raw(refusal["expectedSelector"]) == error)
        at = hex(int(refusal["blockNumber"]))
        try:
            rpc.call("eth_call", [{"to": target, "from": result["relayer"], "data": hx(data)}, at])
            check("FHE historical refusal: " + name, False)
        except RpcError as failure:
            observed = revert_data(failure)
            valid = isinstance(observed, str) and raw(observed)[:4] == error
            check("FHE historical refusal: " + name, valid, observed)
            check("FHE recorded refusal bytes match RPC: " + name,
                  isinstance(observed, str) and observed.lower() == refusal["observedRevertData"].lower())
            if name == "reused-ciphertext-fresh-authorization" and valid:
                outer = raw(observed)
                offset = int.from_bytes(outer[4:36], "big")
                size = int.from_bytes(outer[4 + offset:36 + offset], "big")
                nested = outer[36 + offset:36 + offset + size]
                check("FHE duplicate input error is explicit", nested == selector("InputAlreadyConsumed()"))
            if name == "proof-bound-to-relayer" and valid:
                outer = raw(observed)
                offset = int.from_bytes(outer[4:36], "big")
                size = int.from_bytes(outer[4 + offset:36 + offset], "big")
                nested = outer[36 + offset:36 + offset + size]
                check("FHE alternate-context proof fails input signer validation",
                      len(nested) == 36 and nested[:4] == selector("InvalidSigner(address)"))
        seen.add(name)
    check("FHE all required refusal cases observed", seen == set(derived))
    report.update({"scope": "FHE public authorization, receipt, state-handle, input-consumption, constructor, runtime and ACL examination",
                   "runtimeChecked": True, "fheConstructorChecked": True,
                   "checks": checks, "mismatches": sum(not item["passed"] for item in checks),
                   "operatorReportedDecryption": result.get("viewerDecryption"),
                   "operatorReportedRelayerDenial": result.get("relayerDecryption")})
    report["limits"] = [item for item in report["limits"] if item != "Runtime bytecode/source equivalence was not requested"]
    report["limits"].extend([
        "FHE constructor and FHE/base runtime checks bind local artifacts and source hashes; compiler/build integrity remains trusted",
        "Public examination cannot derive or independently prove ciphertext plaintext; operator decryption is reported separately",
        "This does not independently validate Zama input-proof mathematics, coprocessor computation or KMS cryptography",
        "Alternate-context proof construction is recorded by the operator; its actual historical refusal is independently checked",
        "ACL denial is publicly observed; the operator's SDK denial is not a forged raw KMS request or professional confidentiality audit",
    ])
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("manifest", type=Path)
    parser.add_argument("--env-file", type=Path)
    parser.add_argument("--ca-file", type=Path)
    parser.add_argument("--rpc-env", default="SEPOLIA_RPC_URL")
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    url = os.environ.get(args.rpc_env) or (read_rpc_env_file(args.env_file, args.rpc_env) if args.env_file else None)
    report = inspect(json.loads(args.manifest.read_text()), Rpc(url, args.ca_file))
    args.out.write_text(json.dumps(report, indent=2) + "\n")
    print(json.dumps({"checks": len(report["checks"]), "mismatches": report["mismatches"], "transactionHash": report["transactionHash"]}))
    raise SystemExit(bool(report["mismatches"]))


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, KeyError, RpcError):
        print("FHE examiner failed: required evidence, artifacts or RPC data could not be validated; no success claimed.", file=sys.stderr)
        raise SystemExit(2)
