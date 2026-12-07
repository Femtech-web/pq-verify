# Operational performance and adoption limits

Measured 2026-12-07. Historical Sepolia transactions remain in their original evidence files; these new benchmarks do not replace or reprice them.

Follow-up: PARAMETER_COVERAGE.md adds all parser pairs/HSS depths with separate
sparse/full-tree labels. MEMORY.md measures actual sampled frames using bounded
host-streamed traces. MLDSA.md and OPENZEPPELIN.md retain their distinct local
operations/costs. The original tables below keep their finite workload scope.

**What we built:** Added failure-path, shared-verifier and complete account-call measurements, plus a machine-readable parameter/feasibility report. The cryptographic core, account and compiler settings were not changed.

**Like I'm five:** A bad ticket can take as long to inspect as a good ticket. A ticket torn at the beginning is easy to reject. A ticket with one wrong mark at the very end can make the checker do nearly all the work first.

**Why it matters:** A relayer, wallet or bundler must budget for expensive refusals and choose parameters that fit its transaction route. A cheap parser rejection does not establish cheap rejection of every invalid signature.

**How it fits:** These probes exercise the existing reusable verifier and reference account. They extend the earlier valid-signature and Philogy measurements without changing their security boundaries.

**Code references:** `test/OperationalGas.t.sol` contains `OperationalProbe` and five acceptance/measurement tests. `scripts/performance-fixtures.py` builds reproducible public high-work negative controls. `scripts/performance-report.py` independently checks those controls and records compiler identity, bytecode and the coverage matrix.

**Evidence:** Five new tests pass; the five high-work controls independently fail Python LMS verification. All 1,087 existing independent cryptographic checks still pass. Local numeric outputs are `evidence/performance-{lms-failures,hss-failures,shared,account,bounded}.json`; `evidence/performance.json` binds the source/fixture hashes and aggregates the results.

**Limitations:** These are local execution brackets, not complete transaction receipts or a throughput test. Full-account probes use H5/W4 public test keys. Live H10/W4 and FHE receipts, unsupported parameter combinations, signer timing and actual deployment-fork pricing remain separate.

## Conditions and measurement boundary

Solidity 0.8.28, Cancun, optimizer 10,000 runs, no via IR, no bytecode metadata hash/CBOR; Foundry 1.4.4. `OperationalProbe` starts its gas bracket immediately before the actual external verifier/account call and stops after return. The account bracket includes account verification, policy, storage and target execution. It excludes transaction intrinsic/outer calldata gas, any higher caller setup, and refund subtraction. The high gas reported for an entire Foundry test includes fixture loading/key/tree generation and is **not** the operation gas in these tables.

Tests request `vm.cool` for target addresses. Account probes additionally request cooling for the known storage layout: account slots 0–4, both public-key data slots, and counter slot 0. This controls part of the test context; it does not establish that the bracket is identical to a fresh transaction. For example, repeated calls below show approximately 278 gas difference on the first call, not a clean independently isolated cold-address surcharge. Fresh-frame ABI/memory work and test access-state behavior are included. Read earlier benchmark labels describing a “cold” call as the explicit cooling request, not as traced proof of an entire cold transaction. The Philogy comparison still uses identical boundaries for both implementations.

## LMS: valid, malformed and expensive invalid cases

Each row uses the first authentic `lms-go` gas-corpus signature for that parameter set and exact 32-byte message. A changed final authentication-path byte forces late root mismatch while preserving all hash-chain work. A trailing byte violates the exact encoding length. A separate public search varies only randomizer C over 4,096 deterministic candidates and selects the greatest independently counted chain work; it must parse canonically and fail with `RootMismatch` in Solidity and fail the separate Python verifier.

| LMS / LMOTS | Valid | Early malformed | Extra trailing byte | Late root invalid | Searched high-work invalid |
| --- | ---: | ---: | ---: | ---: | ---: |
| H5 / W4 | 159,346 | 2,939 | 4,715 | 159,367 | 209,587 |
| H10 / W2 | 110,340 | 2,916 | 5,152 | 110,361 | 122,079 |
| H10 / W4 | 186,558 | 2,939 | 4,747 | 186,579 | 207,504 |
| H10 / W8 | 1,301,897 | 2,950 | 4,550 | 1,301,918 | 1,657,643 |
| H15 / W4 | 171,920 | 2,939 | 4,779 | 171,941 | 222,161 |

These are single controlled cases per path, not new population means. The existing `lms-gas.json` retains its 32 valid samples per set. The searched W8 control needs **5,865 chain hashes**, versus 4,590 for its valid baseline. It was found without any private key. That does not forge a valid signature; it makes an invalid canonical-shaped instruction expensive to reject. The finite search does not prove an absolute worst-case bound. Signature/parameter limits, simulation policy and gas caps remain necessary at application boundaries.

A separate bounded-caller control forwards only 50,000 gas to an authentic H10/W8 verification. The low-level call fails with empty return data and is never counted as valid. This establishes the failure convention under insufficient gas; it does not add a gas policy to the core or reference account. A fixed cap must leave enough headroom for the adopter's approved parameters and context.

## HSS: rejection may follow earlier valid levels

The two official Appendix F HSS examples both have two levels, but different parameter sets and arbitrary-length messages. They are measured through `VerifyHarness.hss`, not the ERC-7913 32-byte adapter. Do not compare their work directly to one LMS digest verification as equivalent operations.

| Official example | Signature / message bytes | Valid | Early malformed | First level invalid | Last level invalid | Trailing byte at final level |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| RFC case 1 | 2,644 / 162 | 2,388,781 | 2,711 | 1,232,905 | 2,388,792 | 1,235,808 |
| RFC case 2 | 3,860 / 131 | 1,409,421 | 2,699 | 182,425 | 1,409,432 | 185,328 |

A malformed final signature still requires verifying the preceding child-key certificate in the current implementation. “Malformed inputs fail” must not be translated into “all malformed HSS inputs are cheap.” Changing the parser to pre-scan every level would be a separate security-sensitive optimization needing evidence and review; it was not introduced for this benchmark.

## Repeated and shared verification

Ten sequential calls to the same H10/W4 verifier, key and signature use fresh callee frames. The first measured call costs **186,564** gas, subsequent calls **186,286–186,287**. A second independent helper caller sharing that verifier observes **186,561**, then **186,286**. The verifier retains no mutable key or replay state and its result does not depend on which helper called it.

The first-call difference includes caller ABI/memory behavior. It is not evidence of cryptographic caching, parallel EVM execution, guaranteed batching savings or production throughput. Rechecking a proof is allowed by a stateless verifier; executing an accepted account authorization again is rejected by account nonce policy. These helper workloads are not two complete independent account transactions.

## Complete account calls and migration

The account scenario generates two real RFC-compatible H5/W4 test keys using the existing deterministic Solidity test signer. No mock-success verifier is used. It measures a target failure before the first accepted action, successful protected write, replay refusal, old-authorized key **and verifier** replacement, refusal of a future-nonce instruction from the retired signer, and a new-key protected write. Every signed test instruction uses a distinct one-time leaf; the values/seeds are public test material.

| Local account operation | Execution bracket gas |
| --- | ---: |
| Downstream target reverts after signature acceptance | 223,457 |
| First protected write, counter 0 → 42 | 243,858 |
| Replay of accepted authorization | 6,062 |
| Authorized successor LMS key and verifier installation | 231,938 |
| Retired signer's pre-signed future instruction | 190,950 |
| New signer protected write, counter 42 → 43 | 220,798 |

Assertions require nonce rollback on downstream failure, nonce progression 0 → 1 → 2 → 3 across accepted actions, epoch progression to 2 on rotation, and expected counter states. This is a migration between two genuine LMS configurations; it is **not** implemented LMS-to-ML-DSA migration. The 2,348-byte H5 signature makes 2,692 bytes of encoded `execute` calldata in the first action. Actual Sepolia uses H10/W4 and different runtime gas rules, so these numbers are not predicted Sepolia totals or a savings ratio against the live receipt.

## Parameter coverage and feasible transaction routes

The parser accepts 20 LMS/LMOTS parameter pairs: M32 H5/H10/H15/H20/H25 with N32 W1/W2/W4/W8. Valid fixtures currently cover **9/20 pairs**:

| Height | W1 | W2 | W4 | W8 |
| --- | --- | --- | --- | --- |
| H5 | Valid vectors | Valid vectors | Valid vectors | Valid vectors |
| H10 | Missing valid vector | Valid gas vectors | Valid vectors | Valid vectors |
| H15 | Missing | Missing | Valid vectors | Missing |
| H20 | Missing | Missing | Valid sparse/tall corpus case | Missing |
| H25 | Missing | Missing | Missing | Missing |

This counts available valid tuple coverage, not independent professional review of every implementation branch. HSS parser levels 1–8 are accepted; the digest adapter has a valid level-1 test and official arbitrary-message fixtures cover level 2. Valid level-3–8 combinations are not demonstrated. The development signer remains H10/W4.

`performance.json` lists every accepted pair's signature size, valid-fixture status and conservative hash-call loop bound, `p × (2^w−1) + h + 3`. This is a bound on SHA-256 calls, not a measured worst-case gas proof. Header support alone does not guarantee reasonable signer preparation or that every multilevel HSS case fits a particular transaction limit.

Canonical [ERC-7562 validation](https://eips.ethereum.org/EIPS/eip-7562) has separate gas and encoded-operation limits. All W1 signatures exceed its 8,192-byte UserOperation limit before other fields; measured W8 and both official HSS examples exceed its 500k validation budget. H10/W4 being smaller/cheaper is a possible starting point, not a complete EntryPoint/bundler compatibility result. Ordinary relayed calls have a different route. Applicability of the [EIP-7825 16,777,216 transaction gas cap](https://eips.ethereum.org/EIPS/eip-7825), the actual block limit and fork-specific calldata rules must be checked at submission. A 500M-gas Foundry test configuration grants no equivalent Ethereum transaction capacity. No operations-per-second guarantee follows.

## Deployment, memory and computational cost

Compiler artifact sizes are checked and recorded for both adapters, account and counter in the aggregate JSON. Historical actual verifier/account/counter deployment receipts and the live authorized/FHE actions remain in `EVIDENCE.md`; deployment costs depend on the actual fork. No new deployment transactions were sent for these probes. The assessed ML-DSA candidate's prepared-key/helper deployment costs remain separate and unvalidated for this library.

The initial Foundry trace experiment exceeded the 500M test budget and did not
establish memory. A subsequent bounded host-streamed profiler now measures
actual frames with independent accounting and real-memory controls: sampled
H10/W4 peaks at 2,432 bytes, early malformed at 224, and sampled level-2 HSS at
2,656. See MEMORY.md for exact workloads/runtime/trace hashes and limits. This
does not establish worst-case memory or replace the original gas tables.

## Reproduce without changing historical live evidence

```sh
python3 scripts/performance-fixtures.py --check
forge test --offline --match-contract OperationalGasTest -vv
python3 scripts/performance-report.py
```

The first command reproduces five public adversarial fixtures; the second requires all five new tests to pass and rewrites only their local performance outputs; the third refuses unexpected compiler settings, independently rejects all five high-work controls, hashes sources/fixtures and writes `evidence/performance.json`. Existing cryptographic vectors can additionally be checked with `python3 examiner/check.py`; its core 1,087 verdicts remained unchanged and passed. Nothing in this workflow signs with a live key, spends testnet funds, publishes results or rewrites historical Sepolia evidence.
