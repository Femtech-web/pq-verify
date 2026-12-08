# PQ-Verify

**Post-quantum signature checks for Ethereum smart contracts.**

PQ-Verify lets a contract require a post-quantum signature before it acts: hash-based
[LMS/HSS](https://www.rfc-editor.org/rfc/rfc8554.html), and, as research code,
lattice-based [ML-DSA-44](https://csrc.nist.gov/pubs/fips/204/final) or a composite of
ECDSA and ML-DSA-44. It provides Solidity verifiers behind the standard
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

Confidential-computing protocols face the same question. Zama's FHE is already
post-quantum, and its [post-quantum roadmap](https://www.zama.org/post/zama-post-quantum-roadmap)
moves coprocessor attestations to post-quantum signatures and user-decryption responses
to composite (classical + post-quantum) schemes in Q1 2027, leaving onchain verification
to each host chain. PQ-Verify measures what that verification costs on Ethereum today:
an ML-DSA-44 action and a composite ECDSA + ML-DSA-44 action both ran on Sepolia (see
[Live on Ethereum Sepolia](#live-on-ethereum-sepolia)). This is an independent experiment,
not affiliated with Zama.

## How it works

![How PQ-Verify works: the key holder signs one exact instruction, any relayer delivers it, PQAccount checks it with an ERC-7913 verifier, and only then calls the target](docs/images/how-it-works.png)

1. The key holder signs a 32-byte digest describing one exact action, including the gas
   the target call must receive.
2. Anyone can deliver it. The relayer cannot change it, reuse it, or starve the call of gas.
3. The contract asks the verifier whether the signature is valid, then checks its own
   rules: right key, right chain and contract, not expired, not already used, enough gas.
4. Only then does it call the target, with exactly the signed gas.

The verifier only answers "did this key sign these bytes?". Deciding what a valid
signature may do is the application's job; `PQAccount` shows one tested way to do it.
The full picture, with the signer, SDK and independent examiner, is in the
[system design](docs/images/system-design.png).

## What's included

| Component | Status | Location |
| --- | --- | --- |
| LMS and HSS verification libraries | Experimental | `contracts/crypto/` |
| ERC-7913 LMS and HSS verifiers | Experimental | `contracts/adapters/` |
| `PQAccount` reference account, `ProtectedCounter` demo target | Reference example | `contracts/accounts/`, `contracts/examples/` |
| TypeScript SDK and `pq-verify` CLI | Experimental, `0.x` | npm `pq-verify` |
| `pq-lms` LMS signer (Go) | Development and testnet only | `signer/` |
| ML-DSA-44 and composite ECDSA + ML-DSA-44 verifiers | Research only, repository only | `contracts/experimental/`, `algorithms/mldsa44/` |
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
import { assertAuthorizationCurrent, authorizationDigest, estimateCallGas, prepareAuthorization } from 'pq-verify';
import { signDigest } from 'pq-verify/signer'; // Node only

const client = createPublicClient({ chain: sepolia, transport: http() });
const abi = parseAbi(['function setNumber(uint256)']);

const call = {
  target: counter,
  value: 0n,
  data: encodeFunctionData({ abi, functionName: 'setNumber', args: [43n] }),
};
const authorization = await prepareAuthorization(client, account, {
  ...call,
  callGas: await estimateCallGas(client, account, call), // gas the target is guaranteed
  deadline: BigInt(Math.floor(Date.now() / 1000) + 600),
});
const signature = signDigest('./pq-lms', '.secrets/lms', authorizationDigest(authorization));

await assertAuthorizationCurrent(client, authorization); // refuse stale instructions
// Any relayer may now call:
// account.execute(target, value, data, callGas, nonce, deadline, signature)
```

Deploying your own `PQAccount`, and the full list of things to get right, are in the
[integration guide](docs/INTEGRATION.md).

## Supported algorithms

| Scheme | Status | Evidence |
| --- | --- | --- |
| LMS H10/W4 (SHA-256, types 6/3) | Experimental; the signer's key type | RFC and differential vectors, fuzzing, live Sepolia transactions |
| LMS, all 20 SHA-256 M32/N32 parameter sets | Experimental | Complete trees for H5 and H10; sparse paths for H15–H25 |
| HSS, 1–8 levels | Experimental; no HSS signer | RFC examples (2 levels); levels 1–8 built from H5 trees |
| ML-DSA-44 (Pure, empty context) | Research only, not in the npm package | NIST ACVP vectors, live Sepolia transactions; trusted key registration required |
| Composite ECDSA + ML-DSA-44 | Research only, not in the npm package | Both halves must pass; live Sepolia transactions |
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

Web demo: [https://pq-verify-demo.vercel.app](https://pq-verify-demo.vercel.app)

**LMS account.** An LMS signature
[set the counter to 42](https://sepolia.etherscan.io/tx/0x4c734e22eb4de96b62dd913cdf283eac79db5d91d039536300082152fe913a9a)
and [replaying it was refused](https://sepolia.etherscan.io/tx/0xdb8a0c7f11acaebbf8b73e5e41a5d8aca32deafc26d1b02d26421fe66c201fe5).
The [web demo](demo/README.md) replays this proof in the browser and lets the key holder
relay new increments.

| Contract | Address |
| --- | --- |
| `ERC7913LMSVerifier` | [`0xbc85BaeD7912ecabc44eb8c2ec1b66a61b1A4Ac4`](https://sepolia.etherscan.io/address/0xbc85BaeD7912ecabc44eb8c2ec1b66a61b1A4Ac4) |
| `PQAccount` | [`0x8416F09B05bC2390c0d2024a6330aFeE76d36950`](https://sepolia.etherscan.io/address/0x8416F09B05bC2390c0d2024a6330aFeE76d36950) |
| `ProtectedCounter` | [`0x201997E5518BD3992B17F9e2E38aDFC9407f3327`](https://sepolia.etherscan.io/address/0x201997E5518BD3992B17F9e2E38aDFC9407f3327) |

**One account, three signature families.** A second account moved from LMS to ML-DSA-44
to a composite ECDSA + ML-DSA-44 key without changing its address, with mined refusals
at every stage. An independent examiner re-checks the run: 103 checks, 0 mismatches.

![One account moves from LMS to ML-DSA-44 to composite ECDSA + ML-DSA-44 on Sepolia, with the gas of each action and the refusals at each stage](docs/images/signature-families.png)

| Contract | Address |
| --- | --- |
| `PQAccount` | [`0xC73316CEF5370D224910bE3396e50C7F72e223C6`](https://sepolia.etherscan.io/address/0xC73316CEF5370D224910bE3396e50C7F72e223C6) |
| `ERC7913MLDSA44Verifier` | [`0x79966aa4Da3f87da0A57718ce83aC7a7B11e6D9E`](https://sepolia.etherscan.io/address/0x79966aa4Da3f87da0A57718ce83aC7a7B11e6D9E) |
| `ERC7913CompositeVerifier` | [`0x287B3A11bf768717bAfe62709b4a2f273eBAe071`](https://sepolia.etherscan.io/address/0x287B3A11bf768717bAfe62709b4a2f273eBAe071) |

Every transaction is listed in `evidence/mldsa-sepolia.json`. Deployed bytecode matches a
build of the current sources with this repository's `foundry.toml`.

## Cost

| Operation | Gas | Context |
| --- | ---: | --- |
| Verify an H10/W4 LMS signature | 157k–199k (mean 176k) | Local, 32 signatures |
| Verify an H10/W8 LMS signature | 1.09M–1.59M | Local; smaller signature, more hashing |
| Full `PQAccount.execute`, LMS H10/W4 | 476,717 | Sepolia receipt |
| Full `PQAccount.execute`, ML-DSA-44 | 1,430,800 | Sepolia receipt |
| Full `PQAccount.execute`, composite ECDSA + ML-DSA-44 | 1,443,306 | Sepolia receipt |
| Deploy the ML-DSA-44 core, prepared key and helper | 102.8M in total | Sepolia, three transactions above the 16.7M per-transaction cap |

| Scheme | Public key | Signature |
| --- | ---: | ---: |
| LMS H10/W4 | 56 bytes | 2,508 bytes |
| ML-DSA-44 | 1,312 bytes | 2,420 bytes |
| Composite ECDSA + ML-DSA-44 | 1,332 bytes | 2,485 bytes |

Rejecting a bad signature can cost as much as accepting a good one. Sepolia now prices new
state much higher than Cancun (a first storage write costs about 105,000 gas), so measure
`callGas` with `estimateCallGas` on the chain you use. See [docs/PERFORMANCE.md](docs/PERFORMANCE.md).

## Repository layout

```text
contracts/    Solidity: crypto/, adapters/, interfaces/, accounts/, examples/, experimental/
src/          TypeScript SDK (published as dist/)
signer/       Go LMS development signer
test/         Foundry tests, SDK tests and test vectors
examiner/     Separately written Python RFC 8554, ML-DSA and ECDSA checks; evidence examiners
scripts/      demo/, lifecycle/, analysis/, vectors/, mldsa/, release/
evidence/     Machine-readable results of recorded runs (see docs/EVIDENCE.md)
examples/     standalone/, openzeppelin/, zama/
demo/         Web demo (Vite, React, RainbowKit)
algorithms/   ML-DSA-44 research integration (separate Foundry project)
config/       Static-analysis review files and pinned tool versions
docs/         Guides, threat model, evidence, review records, diagrams (images/)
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
| Gas and memory | [Performance](docs/PERFORMANCE.md), [Memory](docs/MEMORY.md) |
| Key state, rotation, relaying | [Signer operations](docs/SIGNER_OPERATIONS.md), [Migration](docs/MIGRATION.md), [Submission outbox](docs/SUBMISSION.md) |
| Research integration | [ML-DSA-44](docs/MLDSA.md) |
| Examples | [OpenZeppelin](docs/OPENZEPPELIN.md), [Zama FHE](docs/ZAMA.md), [Web demo](demo/README.md), [Website playground](docs/PLAYGROUND.md) |
| Assurance | [Audit readiness](docs/AUDIT_READINESS.md), [Static analysis](docs/STATIC_ANALYSIS.md), [Review records](docs/reviews/README.md) |
| Maintainers | [Releasing](docs/RELEASING.md), [Contributing](CONTRIBUTING.md), [Changelog](CHANGELOG.md) |

## License

MIT. The LMS core is ported from Femtech-web's Bedrock. Third-party code and data are
listed in [NOTICE.md](NOTICE.md).
