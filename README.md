# pq-verify

Experimental post-quantum signature verification and application authorization for Ethereum. The first implementation ports Bedrock's RFC 8554 LMS/HSS core into a separate repository and exposes ERC-7913 adapters. A small account authorizes exact calls; a protected counter provides an observable demonstration.

Think of the verifier as checking a special stamp. The account also checks the destination, instruction, expiry date and sequence number before acting. Neither component replaces Ethereum's native transaction signatures or makes the host blockchain quantum-resistant.

**No professional security audit. Development and testnet use only.** Current evidence and remaining gates are in [docs/EVIDENCE.md](docs/EVIDENCE.md). The LMS Sepolia action and a mined replay refusal are recorded and independently examined. The isolated Zama example also has a live encrypted-state proof, with 100 public examiner checks and separate private-decryption observations.

The first live proof is [this Sepolia action](https://sepolia.etherscan.io/tx/0xea8e2881e026bc6721df0add54ffba4723273d7097c337f0f38a717d2a9cdde5): a real LMS authorization changed the protected counter from 0 to 42, using 472,002 gas. An independent examiner passes 48 checks including deployed source/runtime checks and a [mined replay refusal](https://sepolia.etherscan.io/tx/0x4b72ca87f98f444d5ac4befb3bfd612a0f51ee35fa5e6241bc7359c36a3ecfbf). ML-DSA has been assessed and compiled as a candidate, but its prepared-key registration and integration tests remain pending; see [docs/MLDSA.md](docs/MLDSA.md).

## Reproduce locally

Requirements: Node 22+, npm, Go 1.24+, Python 3, Foundry (`forge`, `cast`, `anvil`) and Solidity 0.8.28. Foundry 1.4.4 is the initial tested toolchain. The compiler is pinned; first setup may download it. From this repository:

```sh
make reproduce
```

This installs locked npm dependencies, builds the contracts and signer, runs Solidity/vector/fuzz tests, Go race tests, SDK checks and the independent examiner, then starts a disposable local Anvil chain. It generates a fresh development LMS key, deploys a verifier/account/counter, signs and submits `setNumber(42)`, independently checks the receipt and state change, replaces the signing key and verifies a subsequent action from the replacement, and stops the chain. The signed public payload and examined outcomes are written under `evidence/`; private signing material stays in ignored `.secrets/` directories. Local transaction hashes cannot be looked up on Sepolia.

`make verify` reruns checks without starting a chain. `python3 scripts/mutations.py` additionally challenges the Solidity suite with four deliberately introduced defects in temporary copies. `python3 examiner/mutations.py` challenges the separate mathematical implementation. These are different scopes and neither is a professional audit.

## Reuse the verifier

```solidity
import {IERC7913SignatureVerifier} from "./contracts/interfaces/IERC7913SignatureVerifier.sol";

// key: canonical 56-byte RFC 8554 LMS public key.
// digest: the exact 32 bytes signed as an LMS message, without personal_sign.
bool valid = IERC7913SignatureVerifier(verifier).verify(key, digest, signature) == 0x024ad318;
```

Verification answers whether that key signed that message. Your application still needs an approved key/verifier, domain separation, action scope and replay protection. A signature from a cryptographically valid but unauthorized key must not grant permission.

The LMS adapter takes raw RFC 8554 keys and signatures. The separate HSS adapter takes 60-byte HSS public keys and RFC HSS signature encoding. Both reject unsupported types and noncanonical lengths. The core libraries can also verify arbitrary byte messages without the bytes32 ERC-7913 boundary.

Initial parser parameters are SHA-256 M32 LMS types 5..9 and N32 LMOTS types 1..4, with HSS levels 1..8. Validation coverage differs by parameter: published RFC examples, W1..W8 differential cases and H20 cases are recorded; a complete honest H25 tree and every HSS-level combination are not. The development signer exposes H10/W4 only (56-byte key, 2,508-byte signature, 1,024 leaves with the final 8 reserved for rotation).

## Sign and submit an account instruction

```ts
import { authorizationDigest, prepareAuthorization, signDigest } from './src/index.js';

const action = await prepareAuthorization(publicClient, account, {
  target, value: 0n, data: encodedTargetCall, deadline,
});
const digest = authorizationDigest(action);
const signature = signDigest('./signer/pq-lms', keyDirectory, digest);
// A relayer calls account.execute(target, value, data, nonce, deadline, signature).
```

`scripts/demo.ts` contains the compiled and exercised full example, including deployment and submission. `src/index.ts` exports the ABI and digest encoder. `node dist/cli.js digest authorization.json` recomputes a payload digest; `parameters` and `inspect <publicKey>` inspect the current LMS support. `signer/pq-lms` provides key generation, signing, public inspection and local cryptographic verification; see [signer/README.md](signer/README.md).

Every instruction binds chain, account, target, value, exact calldata, nonce, deadline, stored signer pair and signer generation. Rotation is an old-authorized self-call; restoring an old key does not revive queued signatures. The account does not implement ERC-4337 or ERC-1271. It deliberately keeps the verifier boundary small so another validated signature family can be added without rewriting authorization policy.

LMS signing state is critical: never clone a live seed or restore an old key directory. A reserved leaf is burned even if submission fails. Account nonces do not repair one-time-key reuse. The software signer does not meet NIST's production hardware operational requirements.

## Sepolia and Zama

`npm run prepare:sepolia` prints the concrete deployment plan without sending anything. Live execution requires a dedicated funded testnet relayer configured in an ignored `.env` file through `SEPOLIA_RPC_URL` and `SEPOLIA_PRIVATE_KEY`; do not paste secrets into chat or commit them. `npm run demo:sepolia` checks chain ID 11155111, deploys zero-value-policy demo contracts, submits the protected zero-ETH action and records real receipts. It applies explicit deployment/action gas bounds. Keep `.secrets/` authoritative and never copy or rewind it.

The isolated [Zama example](docs/ZAMA.md) now reuses the same account for a live encrypted increment. Its public examiner checks caller/input binding, ciphertext state, exact deployed code and ACLs; the viewer privately decrypted 7 and the relayer was denied. No active Zama application is changed. ML-DSA is the signature family named in Zama's roadmap; ML-KEM is key exchange and is outside a signature verifier's purpose. See [docs/DISCOVERY.md](docs/DISCOVERY.md) for the algorithm comparison and actual integration status.

## Review and provenance

- [Architecture and maintainable diagrams](docs/ARCHITECTURE.md)
- [Threat model and operational limits](docs/SECURITY.md)
- [Fair measured benchmark](docs/BENCHMARKS.md)
- [Live Zama example and review](docs/ZAMA.md)
- [Draft public engineering update](docs/PUBLIC_UPDATE.md)
- [Independent AI review and findings](docs/REVIEW.md)
- [Independent examiner, scope and receipt checks](examiner/README.md)
- [Upstream attribution and licensing](third_party/NOTICE.md)

Core source, official fixtures and existing signer work derive from Femtech-web/Bedrock at `69ea4b2e1044322dc72c3c702e29fcea08f30b97`, with MIT attribution preserved. Bedrock's QoreChain-native ML-DSA precompile dependency is not portable to Sepolia and is not advertised here as an Ethereum verifier. Future algorithms require actual code, independent vectors and cost measurements before being described as implemented.
