# PQ-Verify

Hash-based post-quantum signature verification for Ethereum smart contracts.

PQ-Verify lets a contract check an [RFC 8554](https://www.rfc-editor.org/rfc/rfc8554.html)
LMS or HSS signature before it acts. It contains Solidity verifiers behind the
standard [ERC-7913](https://eips.ethereum.org/EIPS/eip-7913) interface, a reference
account that shows how to turn a valid signature into a safe authorization, and a
TypeScript SDK for building and checking those authorizations.

> **Status: experimental and unaudited.** Use it on testnets and for evaluation
> only. Nothing here has had a professional security audit. See
> [SECURITY.md](SECURITY.md) before building on it.

## How it works

A verifier answers one narrow question: *did this public key sign these 32 bytes?*
An application decides everything else: which key it trusts, what the 32 bytes
describe, whether the instruction has expired or already been used.

```mermaid
flowchart LR
  Owner["Owner + LMS signer<br/>(offchain)"] -- "signed instruction" --> Relayer["Any relayer<br/>(untrusted)"]
  Relayer -- "execute(...)" --> Account["Your application<br/>e.g. PQAccount"]
  Account -- "verify(key, digest, sig)" --> Verifier["ERC7913LMSVerifier<br/>(stateless)"]
  Account -- "only if valid, in scope,<br/>unexpired, next nonce" --> Target["Target contract"]
```

The reference `PQAccount` signs an EIP-712 digest that binds the chain, account,
target, value, exact calldata, nonce, deadline and current signer. A relayer can
deliver the instruction but cannot change it or reuse it.

## What PQ-Verify provides

| Component | Status | Where |
| --- | --- | --- |
| LMS and HSS verification libraries | Experimental, reusable | `contracts/crypto/` |
| ERC-7913 LMS and HSS verifiers | Experimental, reusable | `contracts/adapters/` |
| `PQAccount` reference account, `ProtectedCounter` demo | Reference example | `contracts/accounts/`, `contracts/examples/` |
| TypeScript SDK and `pq-verify` CLI | Experimental, `0.x` | `src/`, npm `pq-verify` |
| `pq-lms` LMS signer | Development and testnet only | `signer/` |
| ML-DSA-44 adapter | Research only, not in the npm package | `contracts/experimental/`, `algorithms/mldsa44/` |
| Examples: standalone app, OpenZeppelin account, Zama FHE, web demo | Examples | `examples/`, `demo/` |

## What it does not provide

- **Not an audited or production library.** Do not protect mainnet value with it.
- **Not a post-quantum Ethereum.** Transactions are still sent from ordinary
  ECDSA accounts and consensus is unchanged. PQ-Verify adds a post-quantum
  signature check *inside* an application.
- **Not stateless signing.** LMS is a stateful scheme: every one-time leaf must
  sign exactly one message. Copying or restoring a signing key directory can break
  security, and no onchain nonce can detect that.
- **Not production key custody.** The bundled signer stores its seed in a local
  file and is not an SP 800-208 hardware module.
- **Not ERC-4337 or ERC-1271 support.** `PQAccount` uses direct relayed calls.
- **Not general ML-DSA support.** ML-DSA-44 is a research integration that is only
  safe with trusted, seed-bound key registration.

## Algorithms

| Scheme | Verifier | Evidence | Status |
| --- | --- | --- | --- |
| LMS SHA-256 H10/W4 (types 6/3) | Yes | RFC and differential vectors, fuzzing, live Sepolia transactions | Experimental; the signer's only key type |
| LMS, all 20 SHA-256 M32/N32 pairs (H5–H25, W1–W8) | Yes | Every pair at first/middle/last leaf. Complete trees for H5 and H10 only; H15–H25 use sparse paths | Experimental |
| HSS, 1–8 levels | Yes | RFC Appendix F (2 levels); levels 1–8 built from H5 trees | Experimental; no HSS signer |
| ML-DSA-44 (FIPS 204, pure, empty context) | Per-key adapter | NIST ACVP vectors, local migration | Research only; trusted registration required |
| SLH-DSA, ML-DSA-65/87, HashML-DSA, XMSS, Falcon | No | — | Not implemented |

Details and exact coverage: [docs/ALGORITHMS.md](docs/ALGORITHMS.md).

## Install

```sh
npm install pq-verify viem
```

The SDK is ESM only and needs Node.js 22 or later. `viem` (`^2.25.0`) is a peer
dependency. The package root is browser-safe; `pq-verify/signer` and
`pq-verify/submission` are Node-only.

Solidity sources ship in the npm package. With Foundry, either map them from
`node_modules`:

```toml
# foundry.toml
remappings = ["pq-verify/=node_modules/pq-verify/"]
```

or, once the `v0.1.0` tag is public, install from GitHub:

```sh
forge install Femtech-web/pq-verify@v0.1.0
# remappings = ["pq-verify/=lib/pq-verify/"]
```

Compile with Solidity 0.8.28 or later and EVM version `cancun` or later.

## Use the verifier in your own contract

You do not need `PQAccount`. Store the trusted verifier and key yourself, and sign a
digest that binds your chain, contract and action:

```solidity
import {IERC7913SignatureVerifier} from "pq-verify/contracts/interfaces/IERC7913SignatureVerifier.sol";

// verifier and key come from your own configuration, never from the caller.
// Size the gas budget for the parameter set you accept (H10/W4 needs ~200k; W8 up to ~1.6M).
bytes4 result = IERC7913SignatureVerifier(verifier).verify{gas: 1_000_000}(key, digest, signature);
require(result == IERC7913SignatureVerifier.verify.selector, "invalid signature");
// Your contract still enforces its nonce, deadline and action scope.
```

A full example with its own EIP-712 domain, nonce and deadline is in
[examples/standalone](examples/standalone). The integration checklist is in
[docs/INTEGRATION.md](docs/INTEGRATION.md).

## Build and sign an authorization for `PQAccount`

```ts
import { createPublicClient, http, encodeFunctionData, parseAbi } from 'viem';
import { sepolia } from 'viem/chains';
import { prepareAuthorization, authorizationDigest } from 'pq-verify';
import { signDigest } from 'pq-verify/signer'; // Node only

const client = createPublicClient({ chain: sepolia, transport: http() });
const abi = parseAbi(['function setNumber(uint256)']);
const authorization = await prepareAuthorization(client, account, {
  target: counter, value: 0n, data: encodeFunctionData({ abi, functionName: 'setNumber', args: [43n] }),
  deadline: BigInt(Math.floor(Date.now() / 1000) + 600),
});
const signature = signDigest('./pq-lms', './.secrets/lms', authorizationDigest(authorization));
// Any relayer may now call account.execute(target, value, data, nonce, deadline, signature).
```

Build the signer from the installed package: `cd node_modules/pq-verify/signer && go build -o ../../../pq-lms ./cmd/pq-lms`
(Go 1.24+). See [signer/README.md](signer/README.md) for its state rules.

## Live on Ethereum Sepolia

| Contract | Address |
| --- | --- |
| `ERC7913LMSVerifier` | [`0xbc85BaeD7912ecabc44eb8c2ec1b66a61b1A4Ac4`](https://sepolia.etherscan.io/address/0xbc85BaeD7912ecabc44eb8c2ec1b66a61b1A4Ac4) |
| `PQAccount` | [`0xe5Fd877b8004e4dBb970Aab4eea04d7df0365470`](https://sepolia.etherscan.io/address/0xe5Fd877b8004e4dBb970Aab4eea04d7df0365470) |
| `ProtectedCounter` | [`0x92005bB6a758fE95a3BcE6aA80336bc3139b9515`](https://sepolia.etherscan.io/address/0x92005bB6a758fE95a3BcE6aA80336bc3139b9515) |

Recorded on 2026-12-06:

- [Authorized action](https://sepolia.etherscan.io/tx/0xea8e2881e026bc6721df0add54ffba4723273d7097c337f0f38a717d2a9cdde5):
  an H10/W4 LMS signature set the counter from 0 to 42 (472,002 gas).
- [Replay of the same instruction](https://sepolia.etherscan.io/tx/0x4b72ca87f98f444d5ac4befb3bfd612a0f51ee35fa5e6241bc7359c36a3ecfbf):
  mined and reverted with `InvalidNonce()`.
- [Zama FHE example](https://sepolia.etherscan.io/tx/0x1f23c7222c72dbe373b05bf066a08ebb133a15bc96807042a93a70b25378b71d):
  the same account authorized an encrypted counter update.

The deployed runtime bytecode matches a local build of the current `contracts/`
sources. The live examiner (`examiner/live.py`) rechecks this, along with the
receipts and historical state; see [docs/EVIDENCE.md](docs/EVIDENCE.md).

## Cost

Measured with Solidity 0.8.28, `cancun`, optimizer 10,000 runs:

| Operation | Gas | Context |
| --- | ---: | --- |
| H10/W4 verification (ERC-7913 call) | 157k–199k, mean 176k | Local, 32 signatures |
| H10/W8 verification | 1.09M–1.59M | Local, 32 signatures; smaller signatures, more hashing |
| Full `PQAccount.execute` with H10/W4 | 472,002 | Sepolia receipt, includes 2,852 bytes of calldata |

An H10/W4 signature is 2,508 bytes; the public key is 56 bytes. Invalid signatures
can cost as much as valid ones to reject, so set a gas budget for verification.
More in [docs/PERFORMANCE.md](docs/PERFORMANCE.md).

## Reproduce

Requirements: Node.js 22+, Go 1.24+, Python 3 (tested with 3.12), Foundry 1.4.4 (`forge`, `cast`, `anvil`).

```sh
make setup        # npm ci
make verify       # Solidity, Go race, SDK tests, independent examiner, mutation controls
make reproduce    # also deploys and exercises the account on a disposable local chain
make verify-package  # installs the packed tarball into a fresh project and tests it
```

`make verify-extended` adds static analysis, ML-DSA, the OpenZeppelin example and
memory profiling; it needs `make setup-mldsa` and the pinned tools in
`tools/static-analysis-requirements.txt`.

## Documentation

- [Architecture](docs/ARCHITECTURE.md): components, dependency direction, flows
- [Integration guide](docs/INTEGRATION.md): using the verifier and SDK safely
- [Algorithms and coverage](docs/ALGORITHMS.md)
- [Threat model](docs/THREAT_MODEL.md) and [security policy](SECURITY.md)
- [Evidence and claims](docs/EVIDENCE.md): every public claim and what supports it
- [Performance](docs/PERFORMANCE.md), [memory](docs/MEMORY.md), [benchmark](docs/BENCHMARKS.md)
- [Signer operations](docs/SIGNER_OPERATIONS.md), [key migration](docs/MIGRATION.md), [submission outbox](docs/SUBMISSION.md)
- [ML-DSA-44 research integration](docs/MLDSA.md)
- Examples: [OpenZeppelin](docs/OPENZEPPELIN.md), [Zama FHE](docs/ZAMA.md), [web demo](demo/README.md)
- [Audit readiness](docs/AUDIT_READINESS.md), [static analysis](docs/STATIC_ANALYSIS.md), [past reviews](docs/reviews/README.md)
- [Releasing](docs/RELEASING.md), [changelog](CHANGELOG.md)

## License

MIT. PQ-Verify's LMS core is ported from Femtech-web's Bedrock. Third-party code and
data are listed in [NOTICE.md](NOTICE.md).
