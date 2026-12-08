# Architecture

PQ-Verify separates three questions that are easy to blur together:

1. **Is this signature valid for this key and these 32 bytes?** Answered by the
   stateless verifiers.
2. **Should this signature authorize this action now?** Answered by the
   application, for example `PQAccount`.
3. **Has this one-time key leaf been used before?** Answered offchain by the
   signer's durable state. Nothing onchain can answer it.

![PQ-Verify system design: signers, SDK and independent examiner off-chain; relayer, PQAccount, ERC-7913 verifiers (LMS/HSS, ML-DSA-44, composite) and the target on-chain](images/system-design.png)

## Components and dependency direction

```mermaid
flowchart TB
  subgraph Onchain["Solidity (contracts/)"]
    Crypto["crypto/LMS.sol, HSS.sol<br/>RFC 8554 math, no state"]
    Adapters["adapters/ERC7913LMSVerifier<br/>adapters/ERC7913HSSVerifier"]
    Iface["interfaces/IERC7913SignatureVerifier"]
    Account["accounts/PQAccount<br/>(reference policy)"]
    Counter["examples/ProtectedCounter"]
    App["Your contract<br/>(your own policy)"]
    Exp["experimental/ERC7913MLDSA44Verifier<br/>(research only)"]
  end
  subgraph Offchain["Offchain"]
    SDK["SDK root: digests, preparation,<br/>key inspection, verifyOnchain, rotation"]
    SignerTS["pq-verify/signer (Node)"]
    Outbox["pq-verify/submission (Node)"]
    Go["pq-lms Go signer<br/>seed + durable leaf state"]
  end
  Adapters --> Crypto
  Adapters --> Iface
  Account --> Iface
  App --> Iface
  Exp --> Iface
  Counter -. "only the account may call" .-> Account
  SignerTS --> Go
  Outbox --> SDK
  SDK -. "reads state / eth_call" .-> Account
```

Dependencies point one way. The crypto libraries import only each other. The
adapters depend only on the crypto libraries and the interface. `PQAccount`
depends only on the interface, so any ERC-7913 verifier can sit behind it.
Nothing in `contracts/` depends on Zama, OpenZeppelin or the ML-DSA code. The SDK
root depends only on `viem`.

| Module | Platform | Responsibility |
| --- | --- | --- |
| `pq-verify` (root) = `authorization` + `migration` | Browser and Node | ABIs, EIP-712 digest, account preparation, key inspection, `verifyOnchain`, rotation preparation |
| `pq-verify/signer` | Node | Calls the `pq-lms` binary; never handles the seed itself |
| `pq-verify/submission` | Node | Saves a pre-signed relay transaction before broadcast and reconciles it later |
| `pq-verify` CLI | Node | `parameters`, `inspect`, `digest`; never signs |
| `signer/` (`pq-lms`) | Go, Unix | Key generation, durable leaf reservation, signing, verification |

## The authorization digest

`PQAccount` signs an EIP-712 struct. The LMS key signs the 32-byte digest itself,
with no `personal_sign` prefix; RFC 8554 hashes it again with its own domain tags.

```text
EIP712Domain(name="PQAccount", version="1", chainId, verifyingContract=account)
Call(address target, uint256 value, bytes32 dataHash, uint256 nonce,
     uint256 deadline, bytes32 signerHash, uint256 signerEpoch)

dataHash   = keccak256(exact calldata)
signerHash = keccak256(verifier address (20 bytes) || public key bytes)
```

The nonce starts at 0 and never resets. `signerEpoch` starts at 1 and increases on
every rotation, even back to an earlier key, so old instructions never revive. The
deadline is inclusive. `maxValue` is a per-call ETH ceiling fixed at deployment.
`src/authorization.ts` reproduces this byte for byte; `test/sdk/compat.test.ts`
checks it against a digest the live Sepolia account accepted.

## Executing an authorized call

```mermaid
sequenceDiagram
  participant S as Owner + signer
  participant R as Relayer (untrusted)
  participant A as PQAccount
  participant V as Stored verifier
  participant T as Target
  S->>S: Reserve a fresh LMS leaf durably, then sign the digest
  S->>R: Instruction + signature
  R->>A: execute(target, value, data, callGas, nonce, deadline, signature)
  A->>A: Check nonce, deadline, value ceiling
  A->>V: verify(storedKey, digest, signature)
  V-->>A: 0x024ad318 if valid
  A->>A: Set reentrancy guard, nonce + 1
  A->>A: Revert InsufficientGas() unless callGas is guaranteed
  A->>T: call(data) with value and exactly callGas
  T-->>A: success (any failure reverts everything)
  R->>A: Same instruction again
  A-->>R: InvalidNonce()
```

The relayer chooses nothing that matters: the verifier and key come from account
storage, and every field it submits is covered by the signature. If the target
call fails, the whole transaction reverts, including the nonce, so the same
instruction can be retried until its deadline. The LMS leaf stays used either way.

## Rotating the signer or algorithm

```mermaid
sequenceDiagram
  participant O as Current key
  participant N as New key
  participant SDK as prepareSignerRotation
  participant A as PQAccount
  SDK->>SDK: New verifier must be in the owner's approved list (address + runtime code hash)
  SDK->>N: Sign a separate key-acceptance digest
  N-->>SDK: Proof, verified with the new verifier
  O->>A: Signed execute(account, 0, rotateSigner(newVerifier, newKey), ...)
  A->>A: rotateSigner only runs as this signed self-call
  A->>A: Store new verifier/key, signerEpoch + 1
```

The acceptance check is an SDK safeguard against installing a key nobody holds.
The contract does not enforce it, so an owner who bypasses the SDK can still lock
the account or install a weak verifier. See [MIGRATION.md](MIGRATION.md).

## Signer state

```mermaid
stateDiagram-v2
  [*] --> Available
  Available --> Reserved: lock + persist next leaf (fsync)
  Reserved --> Journaled: sign + persist signature (fsync)
  Journaled --> Released: return signature
  Reserved --> Burned: crash or error
  Released --> Released: same digest again returns the saved signature
  Burned --> [*]: never reused
  Available --> RotationOnly: last 8 leaves
  RotationOnly --> Exhausted
```

One directory on one machine is the safety boundary. A copied directory, a restored
backup or a second machine with the same seed can reuse leaves, and the signer
cannot detect it. See [SIGNER_OPERATIONS.md](SIGNER_OPERATIONS.md).

## Examples that sit outside the library

- `examples/standalone`: a contract with its own EIP-712 domain and nonce that
  calls the LMS verifier directly. No `PQAccount`.
- `examples/openzeppelin`: OpenZeppelin 5.5.0 `Account` + `SignerERC7913` using the
  LMS verifier through direct relays ([OPENZEPPELIN.md](OPENZEPPELIN.md)).
- `examples/zama`: the Sepolia `PQAccount` authorizes an FHE counter update
  ([ZAMA.md](ZAMA.md)). Zama's FHE and key management keep their own security
  assumptions; the LMS check only gates who may call.
- `demo/`: a small web page that reads the live Sepolia contracts and submits
  locally signed authorizations ([demo/README.md](../demo/README.md)).
- `algorithms/mldsa44` + `contracts/experimental`: the ML-DSA-44 research
  integration, built with via-IR in its own Foundry project ([MLDSA.md](MLDSA.md)).
