# Fresh verification baseline

Measured locally on 2026-12-06. This is a comparison of cryptographic verification calls, with equivalent ERC-7913 envelopes. It is not a comparison of complete smart-account workflows or professional audit status.

## Like I'm five

We timed two different machines checking a permission slip. Philogy's machine finished the checking faster. Its slip is much longer, so sending the slip to Ethereum costs more. Our machine checks a standardized LMS signature and can use many different one-time pages within one tree; Philogy's example must replace its whole one-time key after use. Neither machine's checking time alone tells us the cost of the complete wallet action.

## Measured result

Both implementations were compiled with Solidity **0.8.28**, **Cancun**, optimizer **10,000 runs**, **no via IR**, and no bytecode metadata hash/CBOR, through this repository's unchanged Foundry configuration. Foundry 1.4.4 was used. Each was called through the same `FairVerificationProbe.measure` ABI/`STATICCALL` boundary in a fresh frame. The verifier address was explicitly cold before each call. These numbers include the probe's encoding/call/return overhead, so call them measured adapter execution rather than pure hash-kernel gas.

| Metric | LMS H10/W4 adapter | Philogy one-time verifier with benchmark envelope |
| --- | ---: | ---: |
| Samples, identical message digests | 32 | 32 |
| Minimum execution gas | 157,283 | 151,071 |
| Mean execution gas, integer mean | 175,858 | 151,211 |
| Maximum execution gas | 199,143 | 151,401 |
| Cryptographic public key | 56 bytes | 32 bytes |
| Signature | 2,508 bytes | 9,216 bytes |
| Canonical `verify` calldata | 2,756 bytes | 9,412 bytes |
| Mean ordinary calldata charge, 4/16 gas per zero/nonzero byte | 41,968 | 148,665 |
| Runtime bytecode of adapter/envelope | 2,429 bytes | 1,229 bytes |

**Philogy has lower verification execution cost in this measurement.** The longer signature substantially increases calldata. This result does not establish which complete wallet workflow is cheaper, or that standardized LMS is the right choice for every application. LMS's stateful signer is an additional operational burden; Philogy's one-time construction needs whole-key replacement after every authorization.

Machine-readable measurements are in `evidence/philogy-bare-gas.json`. `meanPragueCalldataFloorIncludingBase` is an additional **calculation**, `21,000 + 10 × zeroBytes + 40 × nonzeroBytes`, under EIP-7623's Prague floor formula. It is 125,921 for LMS and 392,663 for Philogy, averaged over the samples. It is not a transaction receipt, does not add the execution probe cost, and is not a current Sepolia gas quotation. The benchmark runs Cancun execution; current Sepolia's newer fork rules and any applicable calldata repricing must be measured separately. The accepted Sepolia account transaction elsewhere in the evidence package is a different operation and must not be compared to this bare Philogy call as an optimization claim.

## Exact source and canonical inputs

`benchmarks/philogy/Lamport.sol` is an unmodified copy of [Philogy's source at commit `0e6a37a13bb872163135a56ec34506532b3183b2`](https://github.com/Philogy/stupidly-simple-pq-signatures-solidity/blob/0e6a37a13bb872163135a56ec34506532b3183b2/src/Lamport.sol). Its MIT license, Copyright 2026 Philippe Dumonet, is preserved alongside it. File hashes and fixture identity are in `benchmarks/philogy/provenance.json`.

The upstream construction has 32 height-8 Merkle trees. Each byte of the digest selects one secret and an eight-sibling authentication path; the recovered public key is the hash of the 32 roots. It is a Lamport-style one-time construction, not an RFC 8554 LMS implementation. Its [upstream Safe integration](https://github.com/Philogy/stupidly-simple-pq-signatures-solidity/blob/0e6a37a13bb872163135a56ec34506532b3183b2/src/SafeLamportSigner.sol) signs a next key and rotates. The upstream approximate 391k Safe approval/rotation figure was not used in this comparison.

`generate.mjs` independently builds the Merkle trees using viem's Keccak primitive. It does not import the upstream Solidity signer. Every one of the 32 Philogy keys is distinct and signs exactly one digest; the public test seeds are deterministic and unsuitable for real accounts. The digest sequence is exactly the existing independent `lms-go` H10/W4 corpus sequence. Each generated authentication path is independently recovered in JavaScript, then the committed signatures are accepted by the unmodified Solidity verifier through the benchmark envelope. The test suite challenges modified digest, wrong public key and modified signature for every sample, plus noncanonical input lengths.

The test-only envelope adds strict 32-byte key and 9,216-byte signature lengths and maps recovered-key equality to ERC-7913 magic. It has no account policy or key rotation. It is intentionally placed under `benchmarks/`, not the reusable production adapter directory. Do not install it as a permanently reusable signer for application funds.

## Reproduce

From the repository root, with locked npm dependencies installed:

```sh
node benchmarks/philogy/generate.mjs --check
forge test --offline --match-contract PhilogyBaselineTest -vv
```

Observed: **3 tests passed, 0 failed**. `--check` regenerates all keys and signatures and requires byte-for-byte equality with the committed fixture. The Foundry benchmark rewrites its measured JSON output. `node benchmarks/philogy/generate.mjs` explicitly regenerates the fixture and preparation timing evidence.

One observed generator run used Node v23.5.0: 5,494.48 ms total public-key/tree preparation and 64.33 ms total signing **with cached trees**, across 32 keys. These are local JavaScript test-generator timings, not upstream CLI performance, secure production signing, or a fair speed comparison against Bedrock's signer. They are recorded separately in `evidence/philogy-preparation.json`; timing changes across machines do not alter the fixture bytes.

## Still unmeasured

Equivalent full Safe/account authorization, mandatory one-time-key rotation, deployment receipts under the actual fork, Philogy failure-path gas, and Zama overhead are not measured by this baseline. The reference account's measured execution is documented separately. Completing those comparisons requires equivalent policies and real operations on both sides. No headline speedup ratio for complete accounts follows from this file.

## Reference-account rotation measurement

The complete local reproduction additionally replaced the account's signer with a fresh H10/W4 key and proved a subsequent authorized state change from that new key. The rotation used **265,940 total transaction gas** on the local Cancun chain; raw receipt evidence is in evidence/local-rotation.json, with independent examination alongside it. This does not establish a Sepolia rotation cost or a comparison against Philogy's Safe key-rotation flow.
