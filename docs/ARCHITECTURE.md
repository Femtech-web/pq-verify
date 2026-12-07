# Architecture

The reusable boundary is `IERC7913SignatureVerifier.verify(bytes key, bytes32 hash, bytes signature)`. Success is exactly `0x024ad318`. The account stores an approved verifier address and key; the transaction sender does not select them. Each adapter treats the hash as the exact 32-byte scheme message. There is no personal-sign prefix. RFC 8554 performs its own domain-separated SHA-256 message hashing.

```mermaid
flowchart LR
  Owner[Owner reviews exact instruction] --> SDK[TypeScript EIP-712 encoder]
  SDK --> Signer[Go development signer: private seed and durable index]
  Signer --> Outbox[Optional local outbox: saved signed relay envelope]
  Outbox --> Relay[Untrusted relayer: public instruction and signature]
  Relay --> Account[PQAccount: scope, expiry, nonce, generation]
  Account --> Adapter[Approved immutable ERC-7913 verifier]
  Adapter --> Core[RFC 8554 LMS or HSS]
  Account --> Target[ProtectedCounter: only account can write]
  RPC[Chain RPC: receipts and historical state] --> Examiner[Separate Python examiner]
  Relay --> Examiner
```

LMS/HSS cryptographic verification is separate from application authorization. Neither the relayer nor the target receives the private signing key. A future algorithm needs a separately validated ERC-7913 adapter; `PQAccount` does not parse LMS indices or lattice polynomials. Algorithm migration is a signed self-call to `rotateSigner`. A new verifier must be an inspected immutable contract; the reference account does not prove an arbitrary contract implements strong cryptography.

## SDK and installed-package boundaries

| Module | Responsibility |
| --- | --- |
| `authorization.ts`, public `pq-verify/authorization` | Pure digest/key helpers and RPC account preparation; no Node signer dependency |
| `signing.ts`, public `pq-verify/signer` | Node-only delegation to the separately built Go development signer |
| `migration.ts`, public `pq-verify/migration` | Owner-approved destination runtime policy, separate new-key acceptance proof and old-authorized self-call preparation |
| `submission.ts`, public `pq-verify/submission` | Optional Node-only immutable raw relay envelope, canonical loading and point-in-time reconciliation; no signing or automatic replacement |
| `examples/consumer` | Independently written application using the installed verifier with its own instruction digest and replay policy |

Preparation snapshots caller inputs before asynchronous work and returns frozen
authorizations. Numbered-block reads reduce mixed-state observations but do not
provide atomic snapshots across reorgs or finality. The contract remains the
authorization boundary. The optional outbox requires an operator-provisioned
durable local directory. It persists exact bytes before sending and distinguishes
not-found results from transport failures. Its receipt checks do not establish the
application result; the examiner separately checks state. The generic Solidity
verifier can be used without any of these SDK/account/signer modules.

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
  participant N as New signer
  participant A as PQAccount
  O->>O: Prepare new verifier and key; inspect both
  O->>N: Separate scoped key-acceptance challenge
  N-->>O: Proof verified with owner-approved destination
  O->>A: Old-signed execute(self,0,rotateSigner(newVerifier,newKey),...)
  A->>A: Validate with current verifier/key/epoch
  A->>A: Increment nonce; invoke self
  A->>A: Store new signer; increment signerEpoch
  Note over O,A: Old queued authorizations cannot revive after away/back rotation
```

The SDK acceptance check prevents accidental installation of an unproven key.
The contract does not enforce this client policy; the current owner can bypass
the helper or deliberately choose an unsafe replacement. The proof consumes a
new-key LMS leaf independently of the old-key rotation signature.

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

The implemented isolated example lives in `examples/zama`. The same Sepolia account calls `ConfidentialCounter.increment`; the target sees the account as `msg.sender`. Input encryption is bound to the counter and checksummed account address. The signed calldata binds the ciphertext handle and proof. The target rejects a consumed input handle, imports the input under FHEVM rules, performs encrypted addition and grants output access to itself plus one immutable viewer. The relayer receives no grant, and public decryption is disabled.

```mermaid
sequenceDiagram
  participant O as Owner/client
  participant R as Relayer
  participant A as Existing PQAccount
  participant C as ConfidentialCounter
  participant Z as Zama FHEVM
  participant V as Authorized viewer
  O->>O: Encrypt input bound to counter and account
  O->>O: Sign exact call with unique LMS leaf
  O->>R: Signed public instruction and input proof
  R->>A: Submit authorized call
  A->>A: Verify scope/signature; advance nonce
  A->>C: increment(handle,proof)
  C->>C: Reject consumed input handle
  C->>Z: Import input; encrypted addition
  C->>Z: Grant contract and viewer access
  V->>Z: Authorized user-decryption request
  Z-->>V: Demo result 7
  Note over R,Z: Relayer ACL denied; global public decryption disabled
```

Nine mock tests challenge caller/contract proof binding, malformed proofs, replay, modified actions, repeated ciphertext and decryption permissions. The live public examiner checks raw LMS authorization, receipts, historical state, exact constructor/runtime, input consumption, per-user ACLs, global public-decryption flag and refusal bytes. Viewer decryption is an operator observation, distinct from public examination; neither establishes the security of the FHE protocol itself. FHEVM can accept empty proof for an already permitted handle or zero; the demonstrated new input has a nonempty proof. No active Zama application is modified.

## Experimental ML-DSA registration and migration

The per-key ERC7913MLDSA44Verifier uses Pure ML-DSA-44 with empty context. The
existing account remains algorithm-neutral; its ordinary old-authorized self-call
installs the new verifier/key and increments its epoch. A separate trusted local
validator binds a retained private KeyGen seed to the exact raw public key and
compares all prepared bytes using independent public arithmetic. The seed never
leaves that host. The adapter pins the approved key/core/blob, while the core
pins its helper on every call. Bypassing registration can create a forgeable
configuration; the constructor cannot prove the derivation.

```mermaid
flowchart LR
  Seed[Private KeyGen seed on trusted host] --> Validation[Independent key and prepared-byte checks]
  Validation --> Blob[Public prepared-key data]
  Validation --> Adapter[Immutable per-key ERC-7913 adapter]
  Old[Current authorized signer] --> Rotation[Exact signed self-call and new-key acceptance]
  Rotation --> Account[PQAccount nonce and epoch]
  Account --> Adapter
  Adapter --> Core[Isolated via-IR ML-DSA-44 core]
  Blob --> Core
  Core --> Helper[Code-hash-bound Keccak helper]
```

LMS/HSS retain their original no-IR build. The optional OpenZeppelin example
uses actual Account/SignerERC7913/SignatureChecker/ERC7821 with a signed direct
relay gateway; its untested EntryPoint validation is disabled. See MLDSA.md,
OPENZEPPELIN.md, MEMORY.md and EXTENDED_HARDENING.md for precise tested limits.
