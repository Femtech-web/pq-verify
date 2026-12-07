# Development signer: failure and recovery boundaries

The development signer is a single-machine tool. It serializes signing, reserves
one-time indices durably, and refuses inconsistent persisted signatures. It does
not provide non-exportable hardware keys, a distributed monotonic counter, or
protection against restoring an entire old snapshot.

## Simple explanation first

**What we built**

The signer now checks every complete saved signature against its saved message
and public key before it releases another signature. New tests run separate
operating-system processes, terminate a process at real reservation/persistence
boundaries, and make workers compete for the last remaining signatures.

**Like I'm five**

Imagine a book of numbered tickets that may each be used once. Before handing out
a ticket, we cross its number off and save the page. A crash cannot casually
uncross it. We also check saved tickets for damage. But if someone secretly
replaces the entire book with an old photocopy, this program cannot know.

**Why it matters**

LMS uses one-time signing keys. Revealing two signatures from one leaf can damage
its security even when neither transaction is mined. An Ethereum account nonce
does not prevent this offchain disclosure.

**How it fits**

The Go signer signs the exact authorization digest prepared for `PQAccount`.
The account handles action scope, nonce, signer epoch and execution atomicity.
The signer handles one-time leaf state. Blockchain submission is deliberately
outside the Go signer, so transaction failures cannot refund signing capacity.

**Code references**

- `signer/internal/keystore/keystore.go`: `Create`, `Open`, `Sign`, `Journal`,
  `Next`, `PublicKey`, and `writeDurable`.
- `signer/internal/hbs/hbs.go`: `SignAt` and strict `Verify`.
- `signer/internal/keystore/process_test.go`: separate-process locking, actual
  abrupt process exits and remaining-capacity contention.
- `signer/internal/keystore/integrity_test.go`: corrupted records/state, public-key
  cache isolation, changed seed and submission-independent leaf persistence.
- `signer/internal/keystore/review_crash_test.go`: intentionally reproduced full
  rollback and cloned-directory risks.

**Evidence**

From the repository root:

```sh
cd signer
GOCACHE=/Users/mac/work/web3/zama/pq-verify/.cache/go-build go test -race ./...
GOCACHE=/Users/mac/work/web3/zama/pq-verify/.cache/go-build go build -o pq-lms ./cmd/pq-lms
```

All signing keys used by these tests are disposable temporary-directory keys.
They do not open the operator's live keystore or edit existing Sepolia evidence.
H5 fixtures make the concurrency/failure tests fast; the CLI continues to generate
only H10/W4 keys. No parameter support or signing convention changed.

The new unrelated-journal-corruption regression failed against the pre-fix
committed keystore: it released another signature despite a damaged persisted
signature. It passes after full journal cryptographic validation. This was a
failure-detection gap; the monotonic counter was still preventing reuse of the
persisted leaf. The improvement does not claim to detect complete state rollback.

Actual subprocess tests use eight workers. For the final-capacity contest, the
test positions a disposable H5 key at index 30: exactly two processes obtain valid
signatures at indices 30 and 31, and six receive exhaustion errors. A separate
shared-handle contest respects the ordinary/rotation boundary. Child processes
exit without running cleanup at reservation, computed-signature and persisted-
signature stages; restart burns unpersisted leaves or returns the exact saved
signature. This tests abrupt process exit, not physical power loss or storage
hardware failure.

**Limitations**

Passing residual tests deliberately show that full rollback and cloning can reuse
leaves. This is not NIST SP 800-208 production key-management compliance, a
professional security audit, or an independent hardware durability test.

## Fault-by-fault operating contract

| Fault or lifecycle event | Code guarantee / evidence | Storage or trust assumption | Required operator action |
| --- | --- | --- | --- |
| Two OS processes open the same key directory | Exclusive nonblocking `flock`; a busy opener gets `ErrLocked`. `TestOSProcessesShareOneLockedIdentity` uses separate processes. | Cooperating processes use the same lock inode on a local filesystem with correct locking semantics. | Retry after the active process exits; do not copy the key to bypass the lock. |
| Goroutines share a `Keystore` handle | A mutex serializes `Sign`; concurrent callers receive distinct indices. `TestConcurrentSigningNeverSharesLeaf`. | Do not close the handle or mutate the test crash hook during signing. | Serialize lifecycle management; multiple goroutines do not require a signing service. |
| Workers compete for final capacity | Exactly available leaves sign; the rest get `ErrExhausted`. `TestOSProcessesCompeteForFinalCapacity` and `TestGoroutinesCompeteForFinalOrdinaryCapacity`. | Same process lock/state, not independently copied directories. | Rotate before exhaustion; reserve use is an operator policy. |
| Process exits after reserving an index | `Next` is atomically replaced and fsynced before computation. Restart skips that index. `TestOSProcessCrashReservationAndPersistence`. | Filesystem honors file/directory fsync and atomic rename. | Retry with a new index; never lower the counter or reclaim the leaf. |
| Process exits after computing but before persisting | No signature is returned; its reserved index remains consumed. Same subprocess test. | No external instrumentation leaks an unfinished signature; storage honors reservation durability. | Treat the reservation as burned. |
| Process exits after signature persistence | An identical digest retrieves exactly the saved bytes and index. Same subprocess test. | Complete persisted journal survives. | Retry exactly the same authorization when it is still valid; a changed digest requires a new leaf. |
| Target reverts after account verification | Signer state remains consumed; account execution rollback is tested in the contract suite. `TestSubmissionOutcomeDoesNotReleaseSigningLeaf` verifies signer persistence across restart. | Go signer does not observe or interpret transaction outcomes. | Diagnose the target failure; retry the same still-valid signature or sign a corrected action with another leaf. |
| Network outage during submission | No network path exists in the Go signer that can undo a completed reservation. | This is a component separation invariant, not an RPC outage simulation in the signer tests. | Check transaction/nonce state independently before retrying. Never reset signing state to match an application nonce. |
| Transaction dropped or replaced | Unmined signatures remain exposed and consumed. Identical retry is cached; a new deadline/payload uses a new leaf. Submission-outcome test. | The operator/SDK determines whether an instruction remains valid onchain. | Inspect receipts and pending account operations. Replacements do not refund indices. |
| Corrupted or torn `state.json` | Invalid JSON, foreign key ID and impossible bounds refuse signing. `TestCorruptStateAndChangedSeedFailClosed`, existing foreign/bounds tests. | Syntactically valid malicious replacement of all state cannot be detected locally. | Preserve evidence; do not hand-edit counters. Retire/rotate the key if state cannot be trusted. |
| Damaged complete journal signature or digest | Every complete record must verify under the derived key, even for a different requested digest. `TestJournalCorruptionStopsCachedAndUnrelatedSigning`, `TestJournalDigestCorruptionStopsSigning`. | At least one trustworthy state source remains; this does not authenticate the whole directory against malicious rollback. | Stop signing and investigate; do not delete records merely to make signing proceed. |
| Complete/torn temporary journal write | Complete temp records count as used; torn temp JSON is ignored while durable `Next` still burns the reservation. `TestTempRecordsAndTornWrites`. | The surviving state file is authoritative for reservations before persistence. | Preserve temporary files during inspection; do not rewind the counter. |
| Journal records a different leaf than its signature | Filename, record index and signature header must agree. `TestJournalLeafMismatchRejected`. | Recorded signature is also cryptographically checked. | Treat it as corruption; stop signing. |
| Same identifier but damaged seed | Existing journal signatures no longer verify after reopening. `TestCorruptStateAndChangedSeedFailClosed`. | With no prior journal, a valid-length replacement seed cannot be distinguished from a different intended key by local syntax alone. | Compare the public key with the independently registered account key before use. Protect `key.json` as secret state. |
| Only state file is rolled back | An intact journal raises the next index beyond saved signatures. `TestStateRollbackCrossChecksJournal`. | Journal remains intact and trustworthy. | Investigate the storage rollback; do not treat this limited protection as permission to restore snapshots. |
| Only journal records are lost | Surviving `Next`/`Released` cannot rewind to a released index. `TestJournalLossNeverRewindsState`. | State survives; identical-signature retry may be unavailable without its record. | Do not reconstruct records by lowering state. Retire/rotate if provenance is uncertain. |
| State file is missing | `ErrNoState`, including for cached requests. `TestMissingStateFailsClosed`. No automatic restore/reclaim API exists. | An external authoritative monotonic record is not implemented. | Retire the key and rotate through an available authorized path. |
| Old whole-directory backup restored | **Not prevented.** `TestResidualFullDirectoryRollbackReusesLeaf` reproduces valid signatures sharing one leaf. | No monotonic state outside the restored directory. | Never restore active signer snapshots. Use validated non-exportable hardware for stronger production guarantees. |
| Two machines initialized from the same state | **Not prevented.** `TestResidualClonedDirectoryReusesLeaf` bypasses local locking. | A local lock cannot see another machine/directory. | Stop both copies; assume exposed indices may overlap; rotate to a fresh key through a still-trusted authority. |
| Malicious rollback or local administrator tampering | **Not prevented when all local evidence can be replaced.** Corruption checks are not anti-tamper hardware. | Trusted local machine, exclusive operator control and durable local storage. | Preserve forensic evidence; use an independent authority/hardware design if this attacker is in scope. |
| User moves to another device | No safe automatic key transfer or anti-cloning proof is implemented. | Deleting an old copy cannot be independently proved by this tool. | Generate a new key on the destination and authorize key rotation from the old device before retiring it. Do not copy the active seed/state. |
| Key approaches exhaustion | CLI reports remaining ordinary/total capacity; eight H10 leaves are reserved operationally for rotation. Exhaustion is terminal for new digests. | `--rotation` is an operator switch; it does not prove a digest is a rotation. | Rotate early, validate the new public key/verifier and preserve receipt evidence. |
| Existing key compromised, unavailable or completely exhausted | No independent recovery authority is built into this single-signer reference account. | The old authority is needed to authorize replacement. A compromised authority can race the legitimate owner. | Do not promise recovery that the account does not implement; decide a separate recovery policy before holding real value. |

## Persistence lifecycle

```mermaid
stateDiagram-v2
    [*] --> Available
    Available --> Reserved: durable Next=q+1 before signing
    Reserved --> Computed: create signature locally
    Computed --> Persisted: write and fsync complete journal record
    Persisted --> Returned: release signature to caller
    Returned --> Returned: identical digest returns identical bytes
    Reserved --> Burned: process exits before persistence
    Computed --> Burned: process exits before persistence
    Persisted --> Returned: restart and retry identical digest
    Burned --> [*]: no reclaim
```

`writeDurable` orders temporary write, file fsync, rename and directory fsync.
Process-exit tests establish the program's order and surviving local files.
They cannot prove behavior of a failing disk controller, VM snapshot, network
filesystem or machine whose entire storage is rolled back.

Journal verification grows with the number of stored signatures. A per-handle,
thread-safe public-key cache avoids rebuilding the Merkle root for each record;
returned public-key bytes are copied so a caller cannot alter the cached key.
The journal is deliberately not pruned automatically. This trade-off favors an
inspectable development signer over a new database or distributed service.

See [signer usage](../signer/README.md), [account security boundaries](SECURITY.md),
and [NIST SP 800-208](https://csrc.nist.gov/pubs/sp/800/208/final).
