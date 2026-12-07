# PQ-Verify

**Post-quantum signature checks for Ethereum smart contracts.**

PQ-Verify lets a contract require a hash-based [LMS/HSS](https://www.rfc-editor.org/rfc/rfc8554.html)
signature before it acts. It provides Solidity verifiers behind the standard
[ERC-7913](https://eips.ethereum.org/EIPS/eip-7913) interface, a reference account that
binds signatures to exact actions, a TypeScript SDK, and a development signer.

> [!WARNING]
> **Experimental and unaudited.** Use it on testnets and for evaluation only. Read
> [SECURITY.md](SECURITY.md) before building on it.

## Why

Ethereum accounts are secured by ECDSA, which a large enough quantum computer could
break. Hash-based signatures such as LMS rely only on the security of SHA-256, and NIST
recommends them where signing state can be managed carefully
([SP 800-208](https://csrc.nist.gov/pubs/sp/800/208/final)).
PQ-Verify brings that check into a contract, so an application can refuse to act unless
a post-quantum key has signed the exact instruction.

It protects the application's decisions, not Ethereum itself: transactions are still
sent by ordinary ECDSA accounts.

## How it works

```mermaid
flowchart LR
  Signer["Key holder<br/>signs offchain"] -- "instruction + LMS signature" --> Relayer["Any relayer<br/>(untrusted)"]
  Relayer -- "execute(...)" --> App["Your contract<br/>or PQAccount"]
  App -- "verify(key, digest, signature)" --> Verifier["ERC-7913 LMS verifier<br/>(stateless)"]
  App -- "only if valid, unexpired,<br/>in scope and unused" --> Target["Target contract"]
```

1. The key holder signs a 32-byte digest describing one exact action.
2. Anyone can deliver it. The relayer cannot change it or reuse it.
3. The contract asks the verifier whether the signature is valid, then checks its own
   rules: right key, right chain and contract, not expired, not already used.

The verifier only answers "did this key sign these bytes?". Deciding what a valid
signature may do is the application's job; `PQAccount` shows one tested way to do it.

## What's included

| Component | Status | Location |
| --- | --- | --- |
| LMS and HSS verification libraries | Experimental | `contracts/crypto/` |
| ERC-7913 LMS and HSS verifiers | Experimental | `contracts/adapters/` |
| `PQAccount` reference account, `ProtectedCounter` demo target | Reference example | `contracts/accounts/`, `contracts/examples/` |
| TypeScript SDK and `pq-verify` CLI | Experimental, `0.x` | npm `pq-verify` |
| `pq-lms` LMS signer (Go) | Development and testnet only | `signer/` |
| ML-DSA-44 adapter | Research only, repository only | `contracts/experimental/`, `algorithms/mldsa44/` |
| Examples and web demo | Repository only | `examples/`, `demo/` |

## Install

```sh
npm install pq-verify viem
```

- ESM only, Node.js 22+. `viem` `^2.25.0` is a peer dependency.
- TypeScript needs `moduleResolution` set to `node16`, `nodenext` or `bundler`.
- `pq-verify` is browser-safe. `pq-verify/signer` and `pq-verify/submission` are Node-only.

The Solidity sources ship in the package. With Foundry, add a remapping:

```toml
# foundry.toml
[profile.default]
solc_version = "0.8.28"
evm_version = "cancun"   # LMS.sol uses MCOPY
libs = ["node_modules"]
remappings = ["pq-verify/=node_modules/pq-verify/"]
```

## Quick start

### 1. Verify a signature in your own contract

You do not need `PQAccount`. Store the verifier and key yourself, and sign a digest that
binds your chain, contract and action:

```solidity
import {IERC7913SignatureVerifier} from "pq-verify/contracts/interfaces/IERC7913SignatureVerifier.sol";

// verifier and key come from your own configuration, never from the caller.
// 1M gas covers H10/W4 keys (about 200k); W8 keys need about 1.7M.
bytes4 result = IERC7913SignatureVerifier(verifier).verify{gas: 1_000_000}(key, digest, signature);
require(result == IERC7913SignatureVerifier.verify.selector, "invalid signature");
// Then enforce your own nonce, deadline and action scope.
```

A complete contract with its own EIP-712 domain, nonce and deadline is in
[`examples/standalone`](examples/standalone) (repository).

### 2. Build the signer and create a key

The signer source ships in the package. Build it into your project, not into
`node_modules`, and keep key directories out of version control:

```sh
go build -C node_modules/pq-verify/signer -o "$PWD/pq-lms" ./cmd/pq-lms   # Go 1.24+
./pq-lms keygen --dir .secrets/lms      # prints the public key, never the seed
echo ".secrets/" >> .gitignore
```

LMS keys are stateful: each of the 1,024 one-time leaves signs exactly one message.
Never copy, restore or share a key directory. See [signer/README.md](signer/README.md).

### 3. Authorize a call through `PQAccount`

```ts
import { createPublicClient, encodeFunctionData, http, parseAbi } from 'viem';
import { sepolia } from 'viem/chains';
import { assertAuthorizationCurrent, authorizationDigest, prepareAuthorization } from 'pq-verify';
import { signDigest } from 'pq-verify/signer'; // Node only

const client = createPublicClient({ chain: sepolia, transport: http() });
const abi = parseAbi(['function setNumber(uint256)']);

const authorization = await prepareAuthorization(client, account, {
  target: counter,
  value: 0n,
  data: encodeFunctionData({ abi, functionName: 'setNumber', args: [43n] }),
  deadline: BigInt(Math.floor(Date.now() / 1000) + 600),
});
const signature = signDigest('./pq-lms', '.secrets/lms', authorizationDigest(authorization));

await assertAuthorizationCurrent(client, authorization); // refuse stale instructions
// Any relayer may now call:
// account.execute(target, value, data, authorization.nonce, deadline, signature)
```

Deploying your own `PQAccount`, and the full list of things to get right, are in the
[integration guide](docs/INTEGRATION.md).

## Supported algorithms

| Scheme | Status | Evidence |
| --- | --- | --- |
| LMS H10/W4 (SHA-256, types 6/3) | Experimental; the signer's key type | RFC and differential vectors, fuzzing, live Sepolia transactions |
| LMS, all 20 SHA-256 M32/N32 parameter sets | Experimental | Complete trees for H5 and H10; sparse paths for H15–H25 |
| HSS, 1–8 levels | Experimental; no HSS signer | RFC examples (2 levels); levels 1–8 built from H5 trees |
| ML-DSA-44 | Research only, not in the npm package | NIST ACVP vectors; trusted key registration required |
| SLH-DSA, ML-DSA-65/87, Falcon, XMSS | Not implemented | — |

Details: [docs/ALGORITHMS.md](docs/ALGORITHMS.md).

## Security at a glance

- **A valid signature is not permission.** Your contract must choose the trusted key and
  verifier, bind chain and action into the digest, and reject replays and expired
  instructions.
- **Keys are stateful.** Reusing a leaf can let an attacker forge signatures, and no
  onchain nonce can detect it. The bundled signer is a development tool, not hardware
  custody.
- **Not audited, and not a post-quantum Ethereum.** The check is post-quantum; the
  surrounding Ethereum transaction is not.

Full threat model: [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md). Every public claim and
the evidence behind it: [docs/EVIDENCE.md](docs/EVIDENCE.md).

## Live on Ethereum Sepolia

| Contract | Address |
| --- | --- |
| `ERC7913LMSVerifier` | [`0xbc85BaeD7912ecabc44eb8c2ec1b66a61b1A4Ac4`](https://sepolia.etherscan.io/address/0xbc85BaeD7912ecabc44eb8c2ec1b66a61b1A4Ac4) |
| `PQAccount` | [`0xe5Fd877b8004e4dBb970Aab4eea04d7df0365470`](https://sepolia.etherscan.io/address/0xe5Fd877b8004e4dBb970Aab4eea04d7df0365470) |
| `ProtectedCounter` | [`0x92005bB6a758fE95a3BcE6aA80336bc3139b9515`](https://sepolia.etherscan.io/address/0x92005bB6a758fE95a3BcE6aA80336bc3139b9515) |

On 6 December 2026 an LMS signature
[set the counter from 0 to 42](https://sepolia.etherscan.io/tx/0xea8e2881e026bc6721df0add54ffba4723273d7097c337f0f38a717d2a9cdde5),
and [replaying it was refused](https://sepolia.etherscan.io/tx/0x4b72ca87f98f444d5ac4befb3bfd612a0f51ee35fa5e6241bc7359c36a3ecfbf).
The deployed bytecode matches a build of the current sources with this repository's
`foundry.toml` (optimizer 10,000 runs, no CBOR metadata). The [web demo](demo/README.md)
replays this proof in the browser.

## Cost

| Operation | Gas | Context |
| --- | ---: | --- |
| Verify an H10/W4 signature | 157k–199k (mean 176k) | Local, 32 signatures |
| Verify an H10/W8 signature | 1.09M–1.59M | Local; smaller signature, more hashing |
| Full `PQAccount.execute`, H10/W4 | 472,002 | Sepolia receipt, 2,852 bytes of calldata |

An H10/W4 signature is 2,508 bytes and the public key 56 bytes. Rejecting a bad
signature can cost as much as accepting a good one. See [docs/PERFORMANCE.md](docs/PERFORMANCE.md).

## Repository layout

```text
contracts/    Solidity: crypto/, adapters/, interfaces/, accounts/, examples/, experimental/
src/          TypeScript SDK (published as dist/)
signer/       Go LMS development signer
test/         Foundry tests, SDK tests and test vectors
examiner/     Separately written Python RFC 8554 verifier and evidence examiners
scripts/      demo/, lifecycle/, analysis/, vectors/, mldsa/, release/
evidence/     Machine-readable results of recorded runs (see docs/EVIDENCE.md)
examples/     standalone/, openzeppelin/, zama/
demo/         Web demo (Vite, React, RainbowKit)
algorithms/   ML-DSA-44 research integration (separate Foundry project)
config/       Static-analysis review files and pinned tool versions
docs/         Guides, threat model, evidence, review records
```

## Development

Requirements: Node.js 22+, Go 1.24+, Python 3 (tested with 3.12), Foundry 1.4.4.

| Command | What it does |
| --- | --- |
| `make setup` | Install locked npm dependencies |
| `make verify` | Solidity tests and fuzzing, Go race tests, SDK tests, independent examiner, mutation controls |
| `make verify-package` | Pack the npm tarball and test it from fresh projects outside the repository |
| `make reproduce` | Deploy, sign, execute and rotate keys on a disposable local chain, then examine the results |
| `make verify-demo` | Install, test and build the web demo against the packed SDK |
| `make verify-extended` | Adds static analysis, ML-DSA, memory profiling and the OpenZeppelin example |

`make verify-extended` needs `make setup-mldsa` and
`python3 -m pip install -r config/static-analysis-requirements.txt`.

## Documentation

| Topic | Document |
| --- | --- |
| Using the verifier and SDK safely | [Integration guide](docs/INTEGRATION.md) |
| Components and flows | [Architecture](docs/ARCHITECTURE.md) |
| Parameter sets and test coverage | [Algorithms](docs/ALGORITHMS.md) |
| What is enforced, and where | [Threat model](docs/THREAT_MODEL.md) |
| Claims and the evidence behind them | [Evidence](docs/EVIDENCE.md) |
| Gas, memory, benchmark | [Performance](docs/PERFORMANCE.md), [Memory](docs/MEMORY.md), [Benchmark](docs/BENCHMARKS.md) |
| Key state, rotation, relaying | [Signer operations](docs/SIGNER_OPERATIONS.md), [Migration](docs/MIGRATION.md), [Submission outbox](docs/SUBMISSION.md) |
| Research integration | [ML-DSA-44](docs/MLDSA.md) |
| Examples | [OpenZeppelin](docs/OPENZEPPELIN.md), [Zama FHE](docs/ZAMA.md), [Web demo](demo/README.md) |
| Assurance | [Audit readiness](docs/AUDIT_READINESS.md), [Static analysis](docs/STATIC_ANALYSIS.md), [Review records](docs/reviews/README.md) |
| Maintainers | [Releasing](docs/RELEASING.md), [Contributing](CONTRIBUTING.md), [Changelog](CHANGELOG.md) |

## License

MIT. The LMS core is ported from Femtech-web's Bedrock. Third-party code and data are
listed in [NOTICE.md](NOTICE.md).
