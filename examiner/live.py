#!/usr/bin/env python3
"""Read-only examiner for a PQAccount transaction; rejects missing evidence.

Uses a separately written ABI/EIP-712 encoder, Python's independent LMS
verifier, and cast only for Ethereum Keccak-256 (hashlib.sha3_256 is different).
No private keys, signing, or transaction submission are supported.
"""
import argparse
import json
import os
import ssl
import sys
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
    return raw(subprocess.check_output(["cast", "keccak"], input=hx(data), text=True).strip())


def selector(name):
    return keccak(name.encode())[:4]


def dynamic(data):
    return word(len(data)) + data + bytes((-len(data)) % 32)


def account_version(m):
    """PQAccount v2 commits the target call's gas; v1 manifests (before 0.2.0) have no callGas."""
    return 2 if "callGas" in m else 1


def digest_of(m):
    signer = keccak(raw(m["verifier"]) + raw(m["publicKey"]))
    version = account_version(m)
    domain = keccak(b"".join((
        keccak(b"EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)"),
        keccak(b"PQAccount"), keccak(str(version).encode()), word(m["chainId"]), address(m["account"]))))
    if version == 2:
        action = keccak(b"".join((
            keccak(b"Call(address target,uint256 value,bytes32 dataHash,uint256 callGas,uint256 nonce,"
                   b"uint256 deadline,bytes32 signerHash,uint256 signerEpoch)"),
            address(m["target"]), word(m["value"]), keccak(raw(m["data"])), word(m["callGas"]),
            word(m["nonce"]), word(m["deadline"]), signer, word(m["signerEpoch"]))))
    else:
        action = keccak(b"".join((
            keccak(b"Call(address target,uint256 value,bytes32 dataHash,uint256 nonce,uint256 deadline,"
                   b"bytes32 signerHash,uint256 signerEpoch)"),
            address(m["target"]), word(m["value"]), keccak(raw(m["data"])),
            word(m["nonce"]), word(m["deadline"]), signer, word(m["signerEpoch"]))))
    return keccak(b"\x19\x01" + domain + action)


def execute_calldata(m):
    data, signature = dynamic(raw(m["data"])), dynamic(raw(m["signature"]))
    if account_version(m) == 2:
        return selector("execute(address,uint256,bytes,uint256,uint256,uint256,bytes)") + b"".join((
            address(m["target"]), word(m["value"]), word(7 * 32), word(m["callGas"]), word(m["nonce"]),
            word(m["deadline"]), word(7 * 32 + len(data)), data, signature))
    return selector("execute(address,uint256,bytes,uint256,uint256,bytes)") + b"".join((
        address(m["target"]), word(m["value"]), word(6 * 32), word(m["nonce"]),
        word(m["deadline"]), word(6 * 32 + len(data)), data, signature))


class RpcError(Exception):
    def __init__(self, error):
        super().__init__(error.get("message", "JSON-RPC error"))
        self.error = error


def tls_context(ca_file=None, use_certifi=False):
    """Keep certificate and hostname verification mandatory.

    Some python.org macOS installs have no configured OpenSSL CA bundle.
    In that case use certifi's maintained Mozilla roots, if installed.
    A caller may explicitly select a trusted CA file; SSL_CERT_FILE also
    remains supported by Python's default-context behavior.
    """
    context = ssl.create_default_context(cafile=ca_file)
    if use_certifi or (ca_file is None and context.cert_store_stats()["x509_ca"] == 0):
        try:
            import certifi
        except ImportError as error:
            raise ValueError("No trusted CA bundle found; provide --ca-file or install certifi") from error
        context.load_verify_locations(cafile=certifi.where())
    if context.verify_mode != ssl.CERT_REQUIRED or not context.check_hostname:
        raise ValueError("TLS verification must remain enabled")
    return context


def read_rpc_env_file(path, variable):
    """Read only the named RPC variable, without shell evaluation or exports.

    Supports ordinary KEY=value and single/double quoted values. No shell
    interpolation or escaped multiline dotenv values are interpreted.
    """
    with path.open(encoding="utf-8-sig") as source:
        for line in source:
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            name, separator, value = line.removeprefix("export ").partition("=")
            if not separator or name.strip() != variable:
                continue
            value = value.strip()
            if value[:1] in ("'", '"'):
                quote = value[0]
                end = value.find(quote, 1)
                if end < 0 or (value[end + 1:].strip() and not value[end + 1:].lstrip().startswith("#")):
                    raise ValueError("Unsupported quoted RPC environment value")
                return value[1:end]
            return value.split(" #", 1)[0].strip()
    return None


class Rpc:
    def __init__(self, url, ca_file=None, use_certifi=False):
        if not url or not url.startswith(("https://", "http://")):
            raise ValueError("set an HTTP(S) RPC URL through --rpc-env")
        self.url = url
        self.sequence = 0
        self.tls_context = tls_context(ca_file, use_certifi)

    def call(self, method, params):
        self.sequence += 1
        request = urllib.request.Request(self.url,
            data=json.dumps({"jsonrpc": "2.0", "id": self.sequence, "method": method, "params": params}).encode(),
            headers={"Content-Type": "application/json"})
        try:
            response = urllib.request.urlopen(request, timeout=30, context=self.tls_context)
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


def revert_data(error):
    """Accept only explicit revert data, never a transport-error message."""
    data = error.error.get("data")
    if isinstance(data, dict):
        data = data.get("data")
    return data if isinstance(data, str) else None


def examine_mined_rejections(m, rpc, successful_block, check):
    rejections = m.get("minedRejections", [])
    if not isinstance(rejections, list):
        raise ValueError("minedRejections must be an array")
    original_input = execute_calldata(m)
    known_error = hx(selector("InvalidNonce()"))
    for index, refusal in enumerate(rejections):
        label = "mined replay " + str(index + 1)
        supported = (isinstance(refusal, dict) and refusal.get("name") == "replay"
                     and isinstance(refusal.get("expectedError"), str)
                     and refusal["expectedError"].lower() == known_error)
        check(label + " declared refusal is supported InvalidNonce replay", supported)
        if not supported:
            continue
        transaction_hash = refusal["transactionHash"]
        if len(raw(transaction_hash)) != 32:
            raise ValueError("Expected a 32-byte rejected transaction hash")
        receipt = rpc.call("eth_getTransactionReceipt", [transaction_hash])
        transaction = rpc.call("eth_getTransactionByHash", [transaction_hash])
        if receipt is None or transaction is None:
            raise ValueError("Mined rejection transaction or receipt is missing")
        block_number = int(receipt["blockNumber"], 16)
        block = rpc.call("eth_getBlockByNumber", [hex(block_number), False])
        if block is None:
            raise ValueError("Mined rejection block is missing")
        check(label + " transaction and receipt hashes match", receipt["transactionHash"].lower() == transaction_hash.lower()
              and transaction["hash"].lower() == transaction_hash.lower())
        check(label + " canonical block", block["hash"] == receipt["blockHash"]
              and transaction["blockHash"] == receipt["blockHash"], receipt["blockHash"])
        check(label + " follows accepted action block", block_number > successful_block, block_number)
        check(label + " receipt failed", int(receipt["status"], 16) == 0, receipt["status"])
        check(label + " targets the same account", (transaction.get("to") or "").lower() == m["account"].lower(), transaction["to"])
        check(label + " input exactly replays original authorization", raw(transaction["input"]) == original_input)
        check(label + " outer transaction value is zero", int(transaction["value"], 16) == 0, transaction["value"])
        check(label + " gas used does not exceed transaction limit", int(receipt["gasUsed"], 16) <= int(transaction["gas"], 16), receipt["gasUsed"])
        parent_block = hex(block_number - 1)
        getter = hx(selector("nonce()"))
        before = rpc.call("eth_call", [{"to": m["account"], "data": getter}, parent_block])
        after = rpc.call("eth_call", [{"to": m["account"], "data": getter}, hex(block_number)])
        check(label + " account nonce is unchanged", len(raw(before)) == 32 and raw(before) == raw(after), {"before": before, "after": after})
        check(label + " original authorization nonce was already consumed", int(before, 16) > int(m["nonce"]), int(before, 16))
        try:
            observed = rpc.call("eth_call", [{"from": transaction["from"], "to": m["account"],
                "data": hx(original_input), "value": "0x0", "gas": transaction["gas"]}, parent_block])
            check(label + " parent-block replay refuses with InvalidNonce", False, observed)
        except RpcError as error:
            data = revert_data(error)
            check(label + " parent-block replay refuses with InvalidNonce", isinstance(data, str)
                  and data.lower() == known_error, data)



def examine_starved_relay(rpc, m, block_tag, check):
    """Replays the original instruction with increasing gas limits at the block before it
    ran. A v2 account must refuse every underfunded relay with InsufficientGas, before any
    limit is enough to execute: a relayer cannot trade gas for a consumed instruction."""
    insufficient = selector("InsufficientGas()")
    call_gas = int(m["callGas"])
    outcomes = []
    for gas in range(150_000, 150_000 + call_gas * 64 // 63 + 450_000, 10_000):
        try:
            rpc.call("eth_call", [{"to": m["account"], "data": hx(execute_calldata(m)), "gas": hex(gas)}, block_tag])
            outcomes.append("executed")
            break
        except RpcError as error:
            data = revert_data(error)
            outcomes.append("insufficient" if isinstance(data, str) and data.startswith(hx(insufficient)) else "other")
    first_success = outcomes.index("executed") if "executed" in outcomes else len(outcomes)
    check("starved relay refused with InsufficientGas before any limit executes",
          "insufficient" in outcomes[:first_success] and "executed" in outcomes,
          {"limitsTried": len(outcomes), "insufficientGas": outcomes.count("insufficient"),
           "otherFailures": outcomes.count("other")})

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
    ) + ((("modified callGas", "callGas", str(int(m["callGas"]) + 1)),) if account_version(m) == 2 else ()):
        changed = dict(m)
        changed[field] = replacement
        rejections.append({"name": label, "at": "before",
                           "call": {"to": m["account"], "data": hx(execute_calldata(changed))},
                           "expectedError": hx(selector("InvalidSignature()"))})
    rejections.extend(m.get("rejections", []))
    if account_version(m) == 2:
        examine_starved_relay(rpc, m, prior_block, check)
    for refusal in rejections:
        block_tag = at_block if refusal.get("at", "after") == "after" else prior_block
        try:
            observed = rpc.call("eth_call", [refusal["call"], block_tag])
            check("eth_call refusal: " + refusal["name"], False, observed)
        except RpcError as error:
            # No generic RPC/network failure is an authorization refusal.
            data = revert_data(error)
            matches = isinstance(data, str) and data.startswith(refusal["expectedError"])
            check("eth_call refusal: " + refusal["name"], matches, data)
    examine_mined_rejections(m, rpc, block_number, check)
    if check_runtime:
        examine_runtime(m, rpc, at_block, check)
    return {"schemaVersion": 1, "scope": "independent transaction, digest, signature and state examination",
            "runtimeChecked": check_runtime,
            "chainId": chain_id, "transactionHash": tx_hash, "blockNumber": block_number,
            "gasUsed": str(int(receipt["gasUsed"], 16)), "checks": checks,
            "mismatches": sum(not item["passed"] for item in checks),
            "limits": ["RPC provider and canonical-chain data are trusted; this is not a light client",
                       "Before/after checks require one relevant operation per examined block",
                       "Derived eth_call refusals are simulations; only separately checked minedRejections establish failed receipts",
                       "Runtime/source checks bind local artifacts and source hashes only; compiler/build integrity is trusted" if check_runtime else "Runtime bytecode/source equivalence was not requested",
                       "LMS signer state, unseen signatures, Zama confidentiality and professional audit are not proved"]}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("manifest", type=Path)
    parser.add_argument("--rpc-env", default="SEPOLIA_RPC_URL")
    parser.add_argument("--env-file", type=Path, help="read only the selected RPC variable if absent from the environment")
    parser.add_argument("--ca-file", type=Path, help="explicit trusted PEM CA bundle; TLS verification remains enabled")
    parser.add_argument("--use-certifi", action="store_true", help="add certifi's maintained Mozilla CA roots")
    parser.add_argument("--require-sepolia", action="store_true")
    parser.add_argument("--check-runtime", action="store_true", help="compare canonical demo runtimes with local Forge artifacts and source hashes")
    parser.add_argument("--out", type=Path)
    args = parser.parse_args()
    rpc_url = os.environ.get(args.rpc_env)
    if not rpc_url and args.env_file:
        rpc_url = read_rpc_env_file(args.env_file, args.rpc_env)
    rpc = Rpc(rpc_url, args.ca_file, args.use_certifi)
    report = examine(json.loads(args.manifest.read_text()), rpc, args.require_sepolia, args.check_runtime)
    encoded = json.dumps(report, indent=2) + "\n"
    if args.out:
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(encoded)
    print(encoded)
    raise SystemExit(bool(report["mismatches"]))


if __name__ == "__main__":
    try:
        main()
    except urllib.error.URLError as error:
        if isinstance(error.reason, ssl.SSLCertVerificationError):
            print("Examiner failed: TLS certificate verification failed. Select a trusted --ca-file or use --use-certifi; verification was not disabled.", file=sys.stderr)
        else:
            print("Examiner failed: RPC transport request did not complete. No success evidence was produced.", file=sys.stderr)
        raise SystemExit(2)
    except (OSError, ValueError, RpcError, subprocess.CalledProcessError):
        # Provider errors can contain credential-bearing endpoint details.
        print("Examiner failed: RPC/evidence/artifact validation did not complete. Check local configuration and historical RPC support. No success evidence was produced.", file=sys.stderr)
        raise SystemExit(2)
