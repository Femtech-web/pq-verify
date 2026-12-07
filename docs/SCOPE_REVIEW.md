# Expanded lifecycle review and remaining work

**Follow-up:** The five repository-controlled tasks listed below were subsequently
implemented and locally tested: parameter/HSS coverage, actual memory profiling,
static-analysis gates, a pinned OpenZeppelin account and experimental
seed-registered ML-DSA-44 migration. See [EXTENDED_HARDENING.md](EXTENDED_HARDENING.md)
for current evidence and limits. The original matrix below records the preceding
snapshot; its pending entries are not the current follow-up status.

Reviewed December 7, 2026 against the eleven Afterlight lessons supplied by the
owner. The current outcome is a better tested development library and an audit
preparation candidate. It is not production authorization approval.

## Professional audit status

No professional audit is commissioned, scheduled or completed. That stage is
deferred to an actual external engagement, with approved scope, reviewer and
budget. It remains a requirement rather than a task our AI reviews can close.
AUDIT_READINESS.md contains the proposed review scope and procurement criteria.
No reviewer has been contacted or paid, and no public release was made.

## What we built

The signer now rejects corrupt complete journal records even when the next
request concerns a different digest. Real process tests challenge locks, abrupt
exits and final-capacity competition. The installed package now contains its
exported JavaScript/declarations and has a separate generic authorization entry
that does not load the Node signer. A fresh consumer used it without PQAccount
or Zama. SDK preparation rejects stale state, preserves caller intent across
awaits, and verifies a proposed destination key under owner-approved runtime
policy. The optional local outbox saves an already signed native envelope and
reconciles its exact transaction ID before retrying. New benchmarks measure
expensive invalid inputs and repeated/full-account calls.

**Like I'm five:** Checking a ticket is only one job. We also tested the ticket
book, the delivery envelope, the door's rules and changing the lock. We found and
fixed damaged-record handling, a missing package entry and a key-selection race.
We still need a qualified outside inspector and production key storage.

**Why it matters:** These were adoption or correctness defects that a successful
verifier demonstration alone would not find. Fixes preserve the old instruction
format and historical live evidence.

**How it fits:** The core and ERC-7913 adapters remain reusable and unchanged.
Account policy, signing state, client preparation and relay persistence have
separate responsibilities. No distributed signer, queue service or custom
cryptographic optimization was introduced.

## Requirements matrix

| Requirement | Current state and evidence | Remaining boundary |
| --- | --- | --- |
| Complete authorization lifecycle | Real Sepolia action and replay; local provisioning, trusted registration, exact scope, execution, failure/retry and rotation; nine new mined combined outcomes | Sole-key loss/compromise/exhaustion has no independent recovery path; no production approval |
| Stateful signer operations | Same-directory OS locking, goroutine serialization, reserve-before-sign, cached retries, journal validation, abrupt process exits, eight-worker capacity contention | Whole-directory rollback/cloning and malicious storage are deliberately reproduced residual risks; no SP 800-208 hardware compliance |
| Performance and scale | Five parameter sets measured valid/invalid/malformed; late HSS failures; shared/repeated calls; full account/rotation; source/fixture-bound report | Valid fixtures cover 9/20 accepted pairs and HSS levels 1/2, not 3–8; peak memory unmeasured; no throughput or worst-case gas proof |
| Safe reusable public API | Packed JS/types and Solidity imports; separate pure/Node entries; strict bytes/integers, exact magic, errors and frozen preparation | Application must choose trusted key/verifier, digest/replay policy, gas budget and custody; raw primitives cannot enforce that policy |
| Combined failures | Actual local lost acknowledgement, outage-before-send, downstream write/nonce rollback, explicit same-signature new envelope, migration/pending conflict, old future authorization after away/back | Transport faults are controlled injections; filesystem power failure, hostile infrastructure and full rollback are not solved |
| Verifiable migration | New-key acceptance domain + approved runtime check; old key authorizes exact self-call; real replacement-verifier/key receipt and next action; retired epoch rejection | Owner can bypass client policy; no implemented cross-family migration or recovery administrator |
| Independent consumer | Fresh AI context installed actual r3 tarball, built shipped signer/contracts, own minimal app/digest; one success and five mined refusals; strict typecheck | One AI exercise, not human adoption, Safe/OpenZeppelin runtime certification or bundler compatibility |
| Independent examination | 1,087 fixture verdicts; mathematical/Solidity mutation controls; historical Sepolia/FHE reports; new 105-check Python lifecycle examiner | Trusted RPC/compiler and finite cases; private FHE plaintext remains operator observation; no professional audit/formal proof |
| Real adoption requirements | Primary ERC-7913, account-framework, ERC-4337/7562 and custody research; explicit gas/size constraints; thirteen unsent questions | No customer interviews, agreed requirements, third-party commitments or outreach |
| Simple modular engineering | Existing core/account/compiler unchanged; conventional Go/TypeScript/Solidity, no new dependency or backend service | Future features must justify added review surface; optional helpers are not required to call the verifier |
| Simple phase explanations | SIGNER_OPERATIONS.md, SUBMISSION.md, PERFORMANCE.md and this report explain purpose/evidence/limits | Documentation and public statements must retain these boundaries as the candidate changes |

## Priorities and dispositions

| Priority | Problem | Disposition |
| --- | --- | --- |
| P1 correctness | Complete journal corruption was ignored on an unrelated signing request | Fixed; regression failed pre-fix, passes with cryptographic validation of all complete records |
| P1 adoption | Actual package omitted its exported runtime and declarations | Fixed; explicit package contents/build and fresh installed consumer pass |
| P1 correctness | Migration callback could change proven key B while action installed A; related mutable-state comparisons | Fixed before release; four regressions failed pre-fix and pass after entry-time snapshots; independent reviewer reran B-only reproduction and it rejects |
| P1 durability claim | Recursively created outbox ancestors were not made durable by final-directory fsync | Fixed by a small explicit precondition: operator provisions the durable directory; missing directory refuses persistence |
| P1 production risk | Cloned or fully rolled-back LMS state can reuse a one-time leaf | Not solved by software here; residual tests/documented retirement and fresh-key rotation; hardware/custody work required |
| P1 future algorithm | An unvalidated ML-DSA prepared-key blob can accept forged messages | No unsafe adapter shipped; registration/reference/vector gates in MLDSA.md remain open |
| P2 assurance | Broader parameter/level coverage, peak-memory tracing, configured static analysis and bounded formal properties | Repository-controlled follow-up, explicitly incomplete; do not advertise complete parameter assurance |
| P2 compatibility | OpenZeppelin/Safe/ERC-4337 complete integration and equivalent full-account competitor benchmark | Separate version-pinned integration work guided by an adopter route, not implied by ERC-7913 interface compatibility |
| External assurance | Professional audit, human feedback and approved production custody | Requires actual external participants/owner decisions; preparation can proceed locally |

## Combined lifecycle outcomes

`make verify-lifecycle` generates new ignored keys, starts a disposable loopback
Anvil chain (31337, Cancun, fee ordering), builds exact native envelopes, then
stops its chain. It never loads `.env` or opens the live signing directories.

| Scenario | Actual outcome |
| --- | --- |
| RPC accepts action but acknowledgement is lost | Known transaction reconciles to successful receipt; counter 42, nonce 1; repeated broadcast does not send again; cached signing consumes no new leaf |
| Transport fails before send | Reloaded envelope is absent/current, then identical raw bytes succeed; counter 43, nonce 2 |
| Target writes then reverts after successful signature verification | Receipt reverts, target remains 0 and account nonce remains 2; signing leaf remains consumed |
| Operator repairs target and explicitly approves a new native envelope | Same PQ authorization/signature succeeds, target 44, account nonce 3; no additional signing leaf |
| Approved rotation races a pending action at nonce 3 | Rotation first in same actual block installs replacement verifier/key, epoch 2, nonce 4; old action reverts and counter remains 43 |
| Replacement key authorizes next action | Counter 55, nonce 5 |
| Current owner explicitly restores earlier verifier/key | Nonce 6, epoch 3 |
| Earlier key's pre-signed future nonce 6 instruction is submitted | SDK flags stale authority; forced negative control still reverts onchain with counter 55 and nonce 6 unchanged |

The initial race test failed because equal fee caps did not produce the assumed
Anvil ordering: the pending action won and rotation reverted `InvalidNonce`.
The harness now sets distinct fee caps and tips and the examiner verifies actual
transaction indices. This is controlled ordering evidence, not a prediction of
real relayer/builder behavior. Both outcomes require receipt reconciliation.

## Evidence and code references

- `make verify`: 43 Solidity tests (including six 512-case fuzz properties), Go
  race suite, 23 SDK tests, build/typecheck, 1,087 independent fixture checks and
  seven mathematical mutation detections pass. Go has 25 substantive top-level
  tests plus its subprocess helper entry; counts are not a coverage percentage.
  `go vet ./...` passes. The 23 SDK tests also pass using Node 22.23.1, separately
  from the Node 23 development run.
- `scripts/lifecycle.ts`: actual EVM, genuine H10/W4 signatures, transport fault
  wrappers, exact envelope reload/retry and historical-state assertions.
- `examiner/lifecycle.py`: independently written ABI/EIP-712 reconstruction,
  Python LMS checks and read-only canonical receipts/state/runtime examination;
  `evidence/lifecycle-examined.json` has 105 checks and zero mismatches. Two
  selected producer expectation/verifier substitutions are rejected by named
  checks, recorded in `evidence/lifecycle-controls.json`.
- `signer/internal/keystore/{keystore,integrity_test,process_test}.go`: corruption,
  persistence, locking, abrupt exits and capacity guarantees.
- `src/{authorization,migration,signing,submission}.ts`: small public helpers;
  `test/sdk/{safety,submission}.test.ts` includes the new negative controls.
- `docs/LIFECYCLE_REVIEW.md` preserves the pre-fix race reproduction and review
  dispositions; `docs/FRESH_CONSUMER.md` and `examples/consumer` preserve actual
  installed-consumer code/results. `docs/INTEGRATION_REVIEW.md` retains the
  earlier failed archive investigation.
- `docs/PERFORMANCE.md`, `evidence/performance.json` and
  `test/OperationalGas.t.sol` bind performance conditions and limitations.

## What remains within our control

The next bounded engineering work is expanding honest parameter/HSS vectors and
memory evidence, adding reproducible static analysis, and choosing one real
account-framework integration to test. Implementing ML-DSA is a distinct
cryptographic integration: validate raw/prepared-key registration, independent
FIPS 204 references, exact context/mode, deployment costs and migration before
advertising support. The roadmap names ML-DSA; ML-KEM is key establishment and
does not belong in a signature adapter. See the verified primary sources and
acceptance gates in MLDSA.md and ADOPTION.md.

We can prepare and remediate an audit candidate, but cannot self-award independent
professional assurance. Safe sole-key recovery requires an adopter's explicit
recovery policy; adding an undisclosed administrator would change the security
model. No broader framework, hardware guarantee or production readiness claim is
inferred from the completed local improvements.
