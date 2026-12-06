# Architecture

The reusable boundary is `IERC7913SignatureVerifier.verify(bytes key, bytes32 hash, bytes signature)`. Success is exactly `0x024ad318`. The account stores an approved verifier address and key; the transaction sender does not select them. Each adapter treats the hash as the exact 32-byte scheme message. There is no personal-sign prefix. RFC 8554 performs its own domain-separated SHA-256 message hashing.

```mermaid
flowchart LR
  Owner[Owner reviews exact instruction] --> SDK[TypeScript EIP-712 encoder]
  SDK --> Signer[Go development signer: private seed and durable index]
  Signer --> Relay[Untrusted relayer: public instruction and signature]
  Relay --> Account[PQAccount: scope, expiry, nonce, generation]
  Account --> Adapter[Approved immutable ERC-7913 verifier]
  Adapter --> Core[RFC 8554 LMS or HSS]
  Account --> Target[ProtectedCounter: only account can write]
  RPC[Chain RPC: receipts and historical state] --> Examiner[Separate Python examiner]
  Relay --> Examiner
```

LMS/HSS cryptographic verification is separate from application authorization. Neither the relayer nor the target receives the private signing key. A future algorithm needs a separately validated ERC-7913 adapter; `PQAccount` does not parse LMS indices or lattice polynomials. Algorithm migration is a signed self-call to `rotateSigner`. A new verifier must be an inspected immutable contract; the reference account does not prove an arbitrary contract implements strong cryptography.

## Exact authorization scope

Domain: `EIP712Domain("PQAccount", "1", chainId, accountAddress)`.

```text
Call(address target,uint256 value,bytes32 dataHash,uint256 nonce,uint256 deadline,bytes32 signerHash,uint256 signerEpoch)
dataHash = keccak256(exact target calldata)
signerHash = keccak256(verifier address bytes20 || public key bytes)
```

`signerEpoch` starts at 1 and increments on every rotation, including restoring the same key. Nonce starts at 0 and never resets. Deadline is inclusive: execution is rejected when block timestamp exceeds it. `maxValue` is an immutable per-call ceiling, not a lifetime spending budget; the demo uses zero. A signature grants its entire exact call, including any self-call rotation. Owners must inspect target code and calldata; a cryptographically valid malicious instruction is still malicious.

```mermaid
sequenceDiagram
  participant S as Owner and signer
  participant R as Relayer
  participant A as PQAccount
  participant V as Approved verifier
  participant T as Protected target
  S->>S: Reserve unique LMS leaf durably
  S->>S: Sign canonical EIP-712 digest
  S->>R: Instruction and signature
  R->>A: execute(target,value,data,nonce,deadline,signature)
  A->>A: Check nonce, deadline, value ceiling
  A->>V: verify(storedKey, scopedDigest, signature)
  V-->>A: ERC-7913 magic
  A->>A: Guard reentrancy; increment nonce
  A->>T: Exact call and value
  T-->>A: Observable state change
  A-->>R: Receipt
  R->>A: Replay same instruction
  A-->>R: InvalidNonce
```

Downstream failure reverts the complete transaction, including nonce and signer changes. The offchain signing leaf remains burned. Retrying the identical digest returns its cached signature; changing the deadline or any field requires a new leaf.

```mermaid
sequenceDiagram
  participant O as Current signer
  participant A as PQAccount
  O->>O: Prepare new verifier and key; inspect both
  O->>A: Old-signed execute(self,0,rotateSigner(newVerifier,newKey),...)
  A->>A: Validate with current verifier/key/epoch
  A->>A: Increment nonce; invoke self
  A->>A: Store new signer; increment signerEpoch
  Note over O,A: Old queued authorizations cannot revive after away/back rotation
```

## Stateful signing operations

```mermaid
stateDiagram-v2
  [*] --> Available
  Available --> Reserved: exclusive lock + mutex; persist next index and fsync
  Reserved --> Journaled: compute signature; persist journal and fsync
  Journaled --> Released: return signature
  Reserved --> Burned: interruption or crash
  Journaled --> Released: identical digest retry returns cached bytes
  Released --> Released: identical digest retry
  Burned --> [*]: never reclaim
  Available --> RotationOnly: final 8 leaves
  RotationOnly --> Exhausted: capacity used
```

One directory on one local machine is the operational boundary. Full directory rollback, cloned seeds on another machine, hostile storage, or backup restoration can defeat software state protection. Missing state is a refusal, not permission to restart at zero. A chain nonce cannot detect a signature that was released offchain and never submitted. Production hardware state management is outside this development signer.

## Zama integration boundary

This is the planned next integration, not an implemented or deployed component. After the Sepolia gate, create an isolated encrypted counter or allowance. `PQAccount` calls the application, so `msg.sender` at the FHE input conversion is the account, not the relayer. Input encryption and proof construction must use that actual caller context. Grant ciphertext permission to the application and a deliberately chosen decryption identity, not implicitly to the transaction relayer. Signing the ciphertext handle and proof bytes binds them but does not make the proof valid or grant decryption permission. No claim about FHE secrecy follows from the plain-counter tests.

The implementation must independently test caller binding, input-proof rejection, ciphertext reuse policy, ACL grants and denied decryption. Current evidence has no Zama result; no active Zama application is modified.
