# Immutable relay transaction outbox

**What we built**

A small local outbox preserves an already approved, already signed Ethereum relay
transaction before submission. It can inspect that exact transaction and, when
appropriate, broadcast exactly the same bytes again.

**Like I'm five**

We save a sealed, addressed envelope before giving it to the delivery person.
If the connection breaks, we look for that envelope's tracking number. We can send
the same envelope again; we do not quietly write a different instruction.

**Why it matters**

A lost RPC acknowledgement does not tell us whether a transaction was accepted.
Automatically making a new authorization can consume another LMS leaf and create
conflicting pending actions. This helper neither signs nor changes an instruction.

**How it fits**

The signer reserves LMS leaves. The account enforces its action nonce and signer
epoch. This outbox separately records the outer EOA transaction and native nonce.
It depends on the public authorization helper and has no dependency on the signer,
Zama, a database, a queue, or a distributed service.

**Code references**

- `src/submission.ts`: `persistSubmission`, `loadSubmission`,
  `inspectSubmission`, `broadcastSubmission`, and the typed failure classes.
- `test/sdk/submission.test.ts`: offline signing plus controlled JSON-RPC models.
- `src/authorization.ts`: `assertAuthorizationCurrent` checks action state without
  silently refreshing nonce, deadline, verifier or key.

**Evidence**

```sh
npm run typecheck
node --import tsx --test test/sdk/submission.test.ts
```

The focused tests cover persistence/corruption, exact envelope scope, dropped and
known-pending transactions, lost acknowledgements, repeated broadcasts, native
nonce replacement/gaps, expired or migrated authority, canonical receipt/reorg
checks, and RPC failures. These are controlled RPC-model tests; the full local
Anvil lifecycle is separate evidence. A successful RPC model is not a live Sepolia
receipt.

The separate real local chain now passes nine mined outcomes and 105 independent
signature/state/receipt/runtime checks, plus two selected evidence-substitution
controls. `make verify-lifecycle` reproduces them. Lost acknowledgements and
pre-send outages are controlled transport injections around an actual Anvil RPC
send; the examiner does not independently observe the transport interruption or
local signing-leaf counter. See SCOPE_REVIEW.md for the combined scenario model.

**Limitations**

This is a local development outbox. It does not select a fee, sign an EOA
transaction, renew an LMS authorization, construct replacement transactions,
choose another relayer, or coordinate multiple machines. A successful receipt
only establishes successful EVM transaction execution; an application-specific
examiner must still verify the expected state change.

## API and immutable record

```ts
const record = await persistSubmission(
  outboxDirectory,
  approvedAuthorization,
  approvedPostQuantumSignature,
  approvedSerializedRelayTransaction,
);

const restored = await loadSubmission(record.file);
const observation = await inspectSubmission(publicClient, restored);
const outcome = await broadcastSubmission(publicClient, restored);
```

`outboxDirectory` must already exist and be durably provisioned by the operator
(including its parent directory entries), with access restricted appropriately.
The helper fails if it is missing; it does not create directories. Provision it
before handling authorizations. A newly created path needs its directory entries
synced under the storage platform's rules before relying on power-loss survival.

`SubmissionRecord` contains the transaction id, authorization, PQ signature,
serialized signed EOA transaction, recovered sender, native transaction nonce,
and an absolute runtime `file` path. The runtime record and authorization are
frozen. The file path is excluded from persisted JSON. Bigints in the file are
canonical unsigned decimal strings, with no leading zeroes. There is no locally
stored pending/mined flag that can masquerade as chain evidence.

The filename is `keccak256(serializedTransaction).json`. Loading validates the
filename, raw transaction hash, recovered sender, native nonce, authorization
context and exact canonical JSON representation. Unknown fields, duplicate keys,
truncated writes or changed derived fields are rejected. Existing records are
never overwritten or silently repaired.

Before any RPC access, the helper reloads the file, checks it against the supplied
record, and fsyncs the file and directory. Initial persistence uses exclusive
`wx` creation, mode 0600, file fsync and directory fsync, inside the pre-existing
durable directory. Durability assumes a trustworthy local filesystem honoring
those operations. A partial file left by an interrupted write is kept for review.

## What a relay envelope may contain

Only pre-signed chain-protected legacy EIP-155 and EIP-1559 transactions are
accepted. The helper recovers the EOA sender and native nonce. The outer target
must be the authorized account, outer ETH value must be zero, and calldata must
exactly encode:

```text
execute(target, value, calldata, applicationNonce, deadline, PQSignature)
```

Every argument must match the provided authorization and PQ signature. Different
calldata, trailing bytes, wrong chain, an outer transfer, contract creation,
unsigned envelopes and other transaction families are rejected. EIP-7702
transaction-side authorizations are outside this helper's accepted envelope types.
The caller must approve the EOA gas/fee limits before signing the envelope.

The outbox treats the PQ signature as approved opaque bytes; it does not claim to
independently prove LMS validity. The onchain account still verifies it. Trusted
account code and application integration remain necessary. Any party holding the
raw signed transaction can broadcast that same approved transaction, so protect
unsubmitted outbox files when action timing is sensitive.

## Observation and retry rules

| Observed state                                                                                                                        | Result                                     | Automatic broadcast |
| ------------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------ | ------------------- |
| Exact transaction has a receipt in the current canonical block, with matching sender, account, input, value and nonce                 | `mined`, execution `success` or `reverted` | No                  |
| Exact transaction is known pending and its account authorization/native nonce remain usable                                           | `pending`                                  | No                  |
| Transaction and receipt are genuinely absent, authorization is current, and both latest/pending native nonce equal the envelope nonce | `ready`                                    | Same raw bytes only |
| Native nonce was consumed, another pending transaction occupies it, or there is a nonce gap                                           | `needs-review`                             | No                  |
| Account nonce, key/verifier/epoch, deadline, value limit or chain no longer match                                                     | `needs-review`                             | No                  |
| Receipt/transaction/block disagree, or receipt is not canonical                                                                       | `needs-review`                             | No                  |
| RPC lookup fails rather than returning an actual not-found result                                                                     | Error                                      | No                  |

Every inspection rereads chain evidence. It does not trust a previous `mined`
observation after a reorg. The check is point-in-time RPC evidence, not a Merkle
proof or finality guarantee, and assumes the queried RPC reports the chain
honestly. A network failure is never interpreted as transaction absence.

`broadcastSubmission` first inspects. It sends only a `ready` record's saved raw
bytes, then inspects again. Concurrent/repeated sends cannot create a different
transaction id or authorize a different action. If submission or the subsequent
observation is uncertain, it throws `SubmissionUncertainError`, containing only
`submissionId` and a safe message, without copying a credential-bearing RPC URL
or underlying provider exception into that error. Inspect that id before retrying.
Pre-broadcast lookup errors propagate for caller handling; they are not permission
to create or resend a different transaction.

## Human decisions that remain

A dropped envelope can be resent while its exact authorization and native nonce
are still valid. A consumed/replaced native nonce requires review. If appropriate,
an operator may explicitly approve a new EOA envelope containing the **same**
authorization/signature, after checking the original outcome. The helper does not
build or link replacements automatically.

Changing the authorized target, value, calldata, account nonce, deadline, verifier
or key is a new authorization. It must go through the normal preparation and
signing process, consuming signing capacity as required. Do not reset LMS state
or confuse a failed EOA transaction with an unused LMS leaf. A reverted outer
transaction may leave the account nonce unchanged while its signature has already
been exposed.
