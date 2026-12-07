# Independent SDK lifecycle review

Maintainer follow-up: the final actual-chain run also detects both selected
public-evidence substitutions through named checks (`lifecycle-controls.json`).
They challenge a false successful-receipt label and substitution of another
reviewed deployment for the verifier actually installed. No tool/parser failure
counts as detection. Producer source hashes are preserved in `lifecycle.json`.

Date: 2026-12-07. A separate AI reviewer inspected the new authorization, migration, signing and submission helpers without implementing them. This is a finite engineering review, not a professional audit, formal proof, custody certification or claim of third-party adoption. No network requests, contact, live signing, or transaction broadcasts were made for this review.

Scope: `src/authorization.ts`, `src/migration.ts`, `src/signing.ts`, `src/submission.ts`, SDK tests and submission documentation. The unchanged onchain account remains the final authorization boundary. A proposed future algorithm, hardware signer or registry is not treated as implemented.

## Findings

| ID | Finding | Impact and disposition at initial review |
| --- | --- | --- |
| LC-R1 | Migration preparation used mutable destination and approved-policy objects across asynchronous work. It encoded a rotation to key A, called the supplied proof callback, then reread the destination key for verification. | **Material SDK correctness defect, reproduced and fixed before release.** A callback or concurrent UI update could change the destination to B and supply a valid B proof over the original challenge while the returned action still installed A. This defeats the helper's claim that possession of the exact installed key was checked and can cause lockout. It does not bypass the old key's required onchain authorization. The reviewer inspected the fixed entry-time snapshots/frozen destination, action and expected authorization plus copied policy hash, and independently reran the same reproduction: B proof was rejected and verification retained A. Four async-mutation regressions pass. |
| LC-R2 | Initial outbox persistence created directories recursively but only fsynced the record and final directory, not newly created ancestor directory entries. | **Resolved through an explicit lean precondition.** The helper no longer creates directories; it requires an existing operator-provisioned durable directory and syncs it before record creation. The reviewer inspected the changed code, documented provisioning responsibility and passing missing-directory regression. The SDK does not certify how that directory was provisioned or whether the filesystem honors fsync; those remain explicit operator/storage assumptions. |
| LC-R3 | The authorization snapshot pins a block number, rather than an EIP-1898 block hash for every read. | Residual observation boundary. A reorg can replace the block at that number between calls. The helper should not describe this as a reorg-proof atomic snapshot or finality guarantee. The signed scope remains exact and the onchain nonce/epoch/key checks fail closed if the prepared state is stale. Submission rechecks are point-in-time, not a guarantee against subsequent chain changes. |
| LC-R4 | The signing wrapper initially accepted any nonempty hex-digit string from the signer, including an odd nibble count. | Low-impact validation inconsistency fixed: the inspected wrapper now requires one or more complete hex-byte pairs. This remains syntax validation, not independent signature verification. No private-key or account-authorization bypass was identified from the original condition. |
| LC-R5 | The first combined-lifecycle examiner compared receipt status and after-state against producer-supplied expectations without independently fixing the scenario model; its replacement runtime comparison used a manifest address not explicitly linked to the installed rotation destination. | Fixed in the inspected checker. It now specifies the nine instructions/statuses/nonces/epochs/counter states independently, derives key B from exact canonical signed rotation calldata and binds that active authority to reviewed verifier B, and requires the exact restoration of key A. Both destination-key acceptance domains are independently rederived. The strengthened local report passes 105 checks with zero mismatches. This was an examiner assurance gap, not a reproduced account or SDK exploit in the actual run. |
| LC-R6 | The first lifecycle examiner checked base account/verifier/counter runtimes, but not the injected `LifecycleTarget` implementation. It observed failed status and target 0 → 44 across retry without independently decoding the original downstream failure cause. | Fixed in the inspected checker and passing strengthened report. It binds target source/compiler/runtime, both account/operator immutables and known local operator; checks failure-flag/number observations across recovery; and reproduces the exact parent-block `ExecutionFailed(Error("injected downstream failure"))`. The real failed receipt and the historical simulated cause are separate observations; the latter is not itself a second mined failure. |

The original findings are preserved above alongside their inspected dispositions. The residual observation/custody boundaries are not presented as fixed by these SDK changes.

## Preserved LC-R1 reproduction

The reviewer ran a local RPC-model reproduction against the pre-fix implementation, without changing repository implementation or tests. The model returned a fixed current account/key, approved immutable runtime bytes and ERC-7913 success **only when its verify call received key B**. `proveNewKey` mutated the caller-owned destination from A to B before returning its proof bytes. The returned action was decoded through the actual account ABI.

Observed output:

```json
{
  "returnedSuccessfully": true,
  "installsOriginalKeyA": true,
  "proofVerifierCheckedKeyB": true
}
```

The core sequence was:

```ts
const destination = { verifier, publicKey: keyA, deadline };
const action = await prepareSignerRotation(client, account, destination, policy, digest => {
  destination.publicKey = keyB;
  return proofFromBOver(digest);
});
// Before the fix: action encoded keyA, while verifier.verify was called with keyB.
```

The actual reproduction used an explicit controlled RPC verdict, not a forged LMS signature or live transaction. A genuine B signer can sign any supplied challenge, so the defect is the inconsistent key selection at the two stages. Tests should also mutate action/options during a delayed RPC preparation and attempt policy-object changes while a proof is pending. Copying only after the first await leaves the same class of race.

After the fix, the reviewer reran the **same B-only-verifier model**. It rejected with `Destination key acceptance proof was rejected`; the observed verification call retained original key A. No network, actual signing, private keys or transaction submission were involved in either reproduction.

## What was checked and passed

The reviewer independently ran `npm test`: **18 SDK tests passed**, with zero failures or skips, on the initial reviewed snapshot. `npm run typecheck` passed. Those initial tests did not catch LC-R1; their successful result must not obscure the finding. The mutable-destination regression and final combined real-chain lifecycle were still pending at that point.

On the corrected implementation, the reviewer independently reran `npm test`: **23 tests passed, zero failures or skips**. This includes the four asynchronous mutation regressions and the missing-directory persistence regression. `npm run typecheck` also passed. These are local/RPC-model acceptance tests; the subsequent genuine-signature Anvil lifecycle is recorded separately below.

Using the new `authorizationDigest`, the reviewer separately recomputed four recorded authorization digests from public JSON: the ordinary Sepolia action, FHE Sepolia action, local rotation and local post-rotation action. **All four matched their recorded digests.** Numeric JSON fields were converted to the SDK's explicit bigint types. The extraction/validation change did not alter the historical EIP-712 domain, Call type, signer hash, epoch, nonce or byte-level digest convention.

Runtime input validation rejects ambiguous/odd input bytes, unsafe integer quantities and empty signer identities. Fresh preparation checks the configured/expected chain, value limit and deadline, and reads account state at one numbered block. `assertAuthorizationCurrent` does not silently renew nonce, signer epoch, deadline, key or verifier. Stale instructions must be inspected and explicitly reauthorized when their meaning changes.

The destination-key proof has a distinct EIP-712 domain and includes the exact old-authorized rotation digest, new verifier and new-key hash. This prevents an ordinary key-acceptance proof from simply becoming an account execution signature. Destination acceptance consumes signing capacity even if migration is later abandoned. The old key still signs the actual self-call separately.

## Policy and migration boundaries

The approved verifier list is an **owner-controlled client policy**, not request input and not an onchain registry. Matching runtime code does not certify algorithm strength, immutable external dependencies, standard compliance, key provenance or professional review. A proxy or verifier with mutable dependencies must not be labeled immutable just because its own outer runtime hash is constant. The adopter must choose reviewed deployments and chain context deliberately.

Onchain `rotateSigner` does not enforce the SDK's policy list or new-key proof. The current owner can bypass the convenience helper, intentionally choose a different verifier, or lock itself out. An attacker without the current signing key still cannot install its own configuration through an unsigned call. A compromised, lost or exhausted current key has no hidden SDK recovery override; any additional recovery authority would require a separate explicit design. Pending instructions can become stale across rotation, and authority must not be silently reinstated to make them work.

## Outbox assessment

The outbox accepts a pre-signed chain-protected legacy or EIP-1559 envelope. It independently recovers the native sender, computes the raw transaction hash, checks native nonce representation, requires the outer account target and zero outer value, and requires exact `execute` encoding of the provided authorization and PQ signature. It neither signs nor selects replacements, fees or relayers.

Persistence uses exclusive creation, canonical JSON and restrictive file modes within a pre-existing durable operator directory. Loading recomputes derived fields and requires exact filename/content equality, rejecting corruption, unknown fields and changed context before RPC access. Existing partial records remain for review rather than being overwritten. A loaded record is frozen, and inspection reloads the durable file instead of trusting an in-memory pending/mined flag. LC-R2 explains why parent-directory provisioning remains an operator precondition.

Inspection distinguishes typed transaction/receipt not-found results from transport failures. A network error is not permission to resend. Exact pending transactions are not rebroadcast automatically. Consumed, replacement-pending, inconsistent or gap native nonces require review. An uncertain send exposes only the known submission ID, without copying a credential-bearing provider exception into that error. Any resend uses the same stored raw bytes, so concurrent retries cannot create a new instruction or transaction ID.

Mined observations compare actual transaction context, receipt and current canonical block metadata; reinspection can identify an orphaned receipt. This trusts the RPC and is not a light client, finality guarantee or atomic future-state promise. Races after preflight can cause rejection or fees; the onchain account still constrains the exact protected action.

The outbox treats the PQ signature as **opaque approved bytes**. Its modeled tests deliberately use an invalid short PQ placeholder to test envelope handling, not cryptography. Onchain verification and a genuine-signature end-to-end lifecycle are separate requirements. A successful receipt establishes successful EVM transaction execution; it does not by itself establish the intended application state change. Keep the application-specific examiner as a separate gate.

## Remaining operational limits

The signer binary and key directory are trusted local inputs; `execFileSync` does not run a shell. The wrapper does not independently verify public-key identity, signature mathematics or index state. The Go signer provides those development operations and still cannot turn an exported seed, cloned directory or fully rolled-back state into hardware-protected custody. Outbox persistence does not repair that limit.

Durability assumes a local filesystem honoring the documented sync/locking operations. Neither helper coordinates cloned machines or provides a distributed monotonic counter. Directory corruption or loss needs operator inspection. Raw signed outbox bytes can be broadcast by anyone holding them; protect timing-sensitive unsubmitted actions. New native fee envelopes, renewed deadlines, changed actions and migrations require explicit approval/signing; they never refund exposed LMS leaves.

The mutation and missing-directory regressions now pass, and the durability boundary is explicit. No additional framework or cryptographic optimization is justified by this review alone.

## Combined local-chain lifecycle review

The primary implementer subsequently ran `scripts/lifecycle.py` and `scripts/lifecycle.ts` against a disposable Cancun Anvil instance. The public files record **nine actual mined outcomes** and an initial independent report of **90 checks, zero mismatches**. These are local-chain results, not new Sepolia receipts. The reviewer inspected the files and source without making RPC requests, signing, broadcasting, or rerunning the chain.

The primary script creates fresh development LMS directories and a durably provisioned outbox, uses published local Anvil relayer accounts, and refuses non-loopback/wrong-chain endpoints. Its lost-acknowledgement transport forwards the actual raw send before throwing; assertions require one send, a mined successful outcome, identical cached PQ signature without another leaf, and no second send when the restored record is already mined. The before-send outage transport throws without forwarding; the real client observes `ready` and submits the same persisted envelope. These are controlled producer-side faults, not an independently observed production outage.

The downstream target writes before an intentional revert; the producer asserts account nonce and target-write rollback, changes only the target's failure flag through an explicit local operator action, then uses a newly approved native envelope with the **identical** PQ authorization/signature. Signer capacity remains consumed. During the pending race, two separate native relayers can submit the same application nonce; fee ordering deliberately places the authorized rotation first in one block. The old operation is mined reverted after it. A later old-key future-nonce instruction remains rejected after the owner deliberately restores that key at a newer epoch.

The reviewer independently checked the intended recorded outcome sequence from the public JSON:

| Outcome | Receipt | Account nonce after | Epoch after | Protected counter after |
| --- | --- | ---: | ---: | ---: |
| Accepted, acknowledgement lost | Success | 1 | 1 | 42 |
| Unsubmitted envelope retried unchanged | Success | 2 | 1 | 43 |
| Downstream write reverted | Reverted | 2 | 1 | 43 |
| Reviewed new envelope, same PQ signature | Success | 3 | 1 | 43 |
| Rotation wins pending race | Success | 4 | 2 | 43 |
| Pending old operation after rotation | Reverted | 4 | 2 | 43 |
| Replacement key controls next action | Success | 5 | 2 | 55 |
| Owner explicitly restores earlier key | Success | 6 | 3 | 55 |
| Old future authorization does not revive | Reverted | 6 | 3 | 55 |

All nine recorded tuples match that independently stated sequence. The first examiner verified genuine LMS signatures, exact scoped execution calldata, raw-transaction hash, canonical mined receipt placement, historical account/counter state, positive pre-action authority, same-block ordering, identical-signature retry and epoch-invalidity of the retired instruction. It explicitly limited transport and signer-leaf observations to producer assertions. LC-R5/R6 above identify where the initial machine checker needed stronger independent scenario/runtime binding; its 90 checks did not establish those additional properties.

The primary implementer then reran the complete local-chain flow with the strengthened examiner: **nine actual mined outcomes, 105 checks, zero mismatches**, recorded in `evidence/lifecycle.json` and `evidence/lifecycle-examined.json`. The reviewer inspected the new checker and report, including passing fixed-model instruction, destination-acceptance scope, fault-target source/runtime/immutable, and exact injected-failure checks. The reviewer also independently reverified all nine scoped observation signatures and separately rederived both canonical rotation encodings and new-key EIP-712 acceptance proofs from the public evidence. These reviewer checks required no RPC requests or private keys.

Transport interruption and no-extra-leaf properties remain primary-script assertions, not facts independently recoverable from public chain state. The demonstrated retirement property is that **old authorizations cannot revive when the same key is restored at a newer epoch**. The owner deliberately restores that key, which can then sign new-epoch instructions; no permanent retired-key ban is implemented.

Current security and architecture documentation correctly describes numbered-block reads as point-in-time observations that are not atomic across reorgs or a finality guarantee. The combined run does not change that boundary, provide hardware custody/clone prevention, establish cross-algorithm migration, or replace professional audit.
