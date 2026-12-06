# Independent examiner

This component was written by a separate AI reviewer from RFC 8554, without importing the Solidity verifier, Go signer, or TypeScript digest encoder. It is engineering cross-checking, not a professional audit or proof of cryptographic security.

From the repository root:

```sh
python3 examiner/check.py --out examiner/results.json
python3 examiner/mutations.py
```

The fixture check requires all four pinned input corpora, rejects missing or substituted fixtures, and returns nonzero for a mismatch. `results.json` records each verdict and SHA-256 hashes of every input fixture. Both published RFC Appendix F HSS examples are checked, their four LMS components are checked separately, the pinned lms-go differential and gas corpora are checked, and additional malformed encodings are rejected. The deterministic parser cases are smoke tests, not exhaustive parser fuzzing. The valid corpus does not cover every combination of supported LMS/LM-OTS types or HSS levels.

`mutations.py` deliberately changes seven mathematical rules in an in-memory copy of this examiner. The published RFC vector must detect each change. This demonstrates useful negative controls for the independent implementation; it is not a Solidity mutation-testing result.

## Examine an actual protected action

`live.py` reads a JSON-RPC endpoint and never signs or broadcasts transactions. It needs Python 3 and the Foundry `cast` command for Ethereum Keccak-256. Python's SHA3-256 is a different algorithm and is intentionally not substituted.

```sh
python3 examiner/live.py evidence/sepolia.json --require-sepolia --check-runtime --out evidence/examined-sepolia.json
```

The endpoint is read from `SEPOLIA_RPC_URL`, or a variable selected with `--rpc-env`. `--env-file .env` can read only that selected RPC value when it is absent from the process environment; other variables, including private keys, are not imported or exported. The parser performs no shell expansion.

TLS certificate and hostname verification always remain enabled. Python's default trusted CA configuration and `SSL_CERT_FILE` are respected. On a Python installation with no configured CA roots, the tool loads certifi's maintained Mozilla roots if certifi is installed. You can explicitly add those roots with `--use-certifi` or select an administrator-approved PEM bundle with `--ca-file`. For the macOS system bundle used for the actual run:

```sh
python3 examiner/live.py evidence/sepolia.json --env-file .env --ca-file /etc/ssl/cert.pem --require-sepolia --check-runtime --out evidence/sepolia-examined.json
```

A certificate error is a failed examination, never permission to disable TLS verification. Do not publish a credential-bearing RPC URL. For a local Anvil endpoint use `--rpc-env LOCAL_RPC_URL` and omit `--require-sepolia`.

The manifest must contain these fields; numeric quantities use decimal strings:

```json
{
  "chainId": "11155111",
  "account": "0x<20-byte address>",
  "verifier": "0x<20-byte address>",
  "publicKey": "0x<RFC8554 LMS public key>",
  "target": "0x<20-byte address>",
  "value": "0",
  "data": "0x<target calldata>",
  "nonce": "0",
  "signerEpoch": "1",
  "deadline": "<Unix seconds>",
  "signature": "0x<RFC8554 LMS signature>",
  "digest": "0x<32-byte EIP712 digest>",
  "transactionHash": "0x<32-byte transaction hash>",
  "expected": {
    "getter": "0x<encoded target view call>",
    "before": "0x<ABI return bytes before transaction>",
    "after": "0x<different ABI return bytes after transaction>"
  }
}
```

The examiner independently recomputes the digest and signature validity, reconstructs the account transaction calldata, checks the mined receipt and canonical block, reads the authorized verifier/public key, signer epoch and nonce before execution, and reads the resulting nonce, signer epoch and target state. Epoch must remain unchanged for ordinary actions and increase by one for an authorized signer rotation. It derives replay, changed-calldata, changed-target and changed-deadline attempts using the original signature and checks exact contract error selectors. Those refusals are `eth_call` simulations at pinned blocks; they are not mined failed transaction receipts. Other refusal calls can be supplied in a `rejections` array.

A separately mined replay refusal can be included as optional evidence:

```json
{
  "minedRejections": [
    {
      "name": "replay",
      "transactionHash": "0x<failed replay transaction hash>",
      "expectedError": "0x756688fe"
    }
  ]
}
```

Only a replay with the known `InvalidNonce()` selector is supported. The checker fetches the failed transaction and receipt, checks canonical block placement after the accepted action, requires the exact original account calldata and zero transaction value, checks unchanged account nonce across the failed block, and reproduces `InvalidNonce()` at its parent block using the transaction's sender and gas limit. A generic transport/RPC error is not refusal evidence. A mined replay adds 12 checks; it does not turn the separately simulated modified-instruction cases into mined refusals.

Historical state queries must be supported by the RPC. There must be only one relevant state-changing operation per examined block for the before/after comparisons to attribute the change precisely. An unavailable historical query fails instead of silently treating unsupported evidence as success.

`--check-runtime` additionally compares deployed code with the canonical local Forge artifacts for the LMS verifier, account, and optional counter. It patches only the reviewed `maxValue` and counter-account immutables and checks local source hashes against compiler metadata. Run `forge build` first; compiler/build integrity remains trusted. A mock matching-code control passes and a one-byte corrupted verifier control fails. Actual RPC runtime results require a passing run of the command.

This does not establish independent compiler correctness, host-chain consensus security, absence of undisclosed signing-index reuse, future signer-state safety, or Zama ciphertext confidentiality. A malicious RPC can fabricate answers; this tool is not a light client. No live Sepolia result is asserted until an actual manifest and endpoint pass the command.

## Public FHE examination

`python3 examiner/zama.py evidence/zama-sepolia.json --env-file .env --out evidence/zama-sepolia-examined.json` checks public authorization, receipt/state, constructor, compiler/source/runtime bindings, per-user ACLs, disabled global public decryption and six historical refusal cases. It reuses the separately written RFC 8554 examiner and manually encodes the application calls. It never receives a viewer private key and cannot derive private plaintext. `python3 examiner/zama_controls.py` runs four offline source/runtime substitution controls. See docs/ZAMA.md and docs/FHE_REVIEW.md for assumptions; none of these checks is a professional audit or proof of FHE/KMS cryptographic security.
