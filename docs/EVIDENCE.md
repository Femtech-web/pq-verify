# Evidence and claims

This page lists every material public claim, the evidence behind it and how far
that evidence goes. Nothing here is a professional audit.

**Classification**

- **Verified**: directly supported by reproducible evidence in this repository.
- **Qualified**: supported only under the stated assumptions, configurations or samples.
- **Experimental**: a working research implementation with open assurance gaps.
- **Unverified**: not yet supported by evidence.

## Claim matrix

| Claim | Class | Evidence | Limits |
| --- | --- | --- | --- |
| The LMS/HSS verifier accepts the RFC 8554 Appendix F examples and rejects altered ones | Verified | `test/LMSVectors.t.sol`, `examiner/check.py` → `examiner/results.json` | Two published examples (both 2-level HSS) |
| Solidity agrees with Trail of Bits `lms-go` on the differential corpus | Verified | `test_lmsgo_verdictsAgreeOnEveryCase` (371 cases), Python examiner (1,087 checks) | Project-generated vectors from an independent library |
| All 20 LMS parameter pairs verify | Qualified | `test/ParameterCoverage.t.sol`, `examiner/coverage.py` (882 checks) | Complete trees only for H5/H10; H15–H25 use sparse paths ([ALGORITHMS.md](ALGORITHMS.md)) |
| HSS with 1–8 levels verifies | Qualified | `test_hssLevels1Through8WithMixedLmotsAndLateFailures` | One hierarchy of H5 trees; not every parameter combination |
| Malformed keys and signatures are rejected without reverting | Verified (finite) | Six fuzz properties × 512 runs (`test/LMSProperties.t.sol`), 512 random parser cases in the examiner | Fuzzing is not proof |
| The ERC-7913 adapters return `0x024ad318` only for valid signatures | Verified (finite) | `ParameterCoverage`, `HSSAdapter`, `LMSProperties`; OpenZeppelin `SignatureChecker` boundary tests | — |
| The Solidity test signer used by account tests follows RFC 8554 | Verified | `test_testSignerReproducesRfcTestCase2ChildKey` rebuilds the published RFC key | H5 only |
| `PQAccount` binds chain, account, target, value, calldata, nonce, deadline, signer and epoch | Verified | `test/PQAccount.t.sol` (19 tests), live examiner's derived refusals | — |
| A relayer cannot starve a signed action of gas | Verified (finite) | 0.2.0 signs `callGas`; `test/GasGriefing.t.sol` sweeps relayer gas limits (0 starved calls; the 0.1.0 control is starved), fuzzing, value and rotation cases; the live examiner confirms `InsufficientGas()` before success on Sepolia | Sampled gas limits; residual: a signed `callGas` that is too low fails and reverts |
| Replayed instructions are rejected | Verified | Mined Sepolia replay `0x4b72…cfbf` reverted with `InvalidNonce()`; account tests | — |
| The SDK digest equals the contract's | Verified | `test/sdk/compat.test.ts` (known answer from the live account); live examiner recomputes it in Python | — |
| A real LMS signature authorized a Sepolia state change (0.2.0 account) | Verified | `evidence/sepolia.json`, `sepolia-replay.json`, `sepolia-examined.json` (50 checks, 0 mismatches) | One action and one mined replay, 2026-12-08 |
| The deployed Sepolia bytecode matches the current source | Verified | `--check-runtime` in `sepolia-examined.json`; runtime checks in `mldsa-sepolia-examined.json` | Trusts the local compiler |
| Signer rotation requires the current key and invalidates old instructions | Verified | `test_verifierSubstitutionRequiresOldSignerAuthorization`, `test_rotationAwayAndBackDoesNotRevivePresignedInstruction`, local rotation evidence | — |
| Migration to a new key or algorithm is safe | Qualified | SDK `prepareSignerRotation` checks an approved verifier list and a new-key proof (`test/sdk/safety.test.ts`) | The contract does not enforce these checks; an owner can still install a bad key or verifier |
| The signer never reuses a leaf | Qualified | `signer/internal/keystore` tests: OS processes, crashes at each stage, journal corruption, final-capacity races, closed handles, conflicting journal records | One directory on one machine; copied or rolled-back state can reuse leaves (deliberate residual tests). A closed-handle misuse found in review was fixed in this release |
| LMS/HSS verification agrees with an independent implementation on adversarial inputs | Verified (finite) | Invariant review: 4,867 differential inputs across all 20 pairs, H5–H25 and HSS 1–8, 0 mismatches; 3,000-run no-revert fuzzing; 300 random SDK/contract digests equal | AI-assisted review, not an audit |
| The npm package installs and works outside the repository | Verified (local tarball) | `scripts/release/check-package.mjs` → `evidence/history/v0.1.0/release-0.1.0.json`; rerun for 0.2.0 before publishing | Registry install is checked only after publication; the published 0.1.0 matches its tested tarball (same sha512) |
| The SDK root is browser-safe | Verified | Import-graph checks in `test/sdk/compat.test.ts` and the package check; production Vite build of `demo/` | — |
| OpenZeppelin `Account` + `SignerERC7913` works with the LMS verifier | Qualified | `examples/openzeppelin` (14 Foundry tests pass on the 0.2.0 account, 2026-12-08); 13 mined local outcomes recorded for 0.1.0 in `history/v0.1.0/openzeppelin.json` | Direct relay on local Anvil; UserOperation path disabled; no bundler or Safe |
| The Zama example authorizes an encrypted update with LMS | Qualified | Sepolia tx `0x1f23…b71d` through the 0.1.0 account, `history/v0.1.0/zama-sepolia-examined.json` (100 checks); 9 mock tests pass on 0.2.0 | Decryption result is an operator observation; says nothing about Zama's own cryptography |
| ML-DSA-44 verification passes NIST vectors | Experimental | 25 ACVP KeyGen + 34 sigVer cases agree across EVM, `dilithium-py` and PQClean (`evidence/mldsa-vectors.json`) | Trusted seed-bound registration required; helper generator provenance gap ([MLDSA.md](MLDSA.md)) |
| LMS → ML-DSA-44 → LMS account migration works | Experimental | `evidence/mldsa-local.json`, `mldsa-local-examined.json` (119 checks, 0 mismatches, 0.2.0 account, 2026-12-08) | Local Anvil |
| ML-DSA-44 and composite ECDSA + ML-DSA-44 authorize Sepolia actions; wrong keys, changed instructions, replays and either composite half alone are refused | Experimental | `evidence/mldsa-sepolia.json` (7 deployments, 10 mined steps), `mldsa-sepolia-examined.json` (103 checks, 0 mismatches; a tampered copy fails 4) | One account; trusted seed-bound ML-DSA registration; development signers |
| The composite verifier needs both signatures | Verified (finite) | `algorithms/mldsa44/test/Composite.t.sol` (8 tests incl. fuzzing) and the two mined composite refusals | Research code |
| H10/W4 verification costs about 176k gas | Qualified | `evidence/lms-gas.json` (32 samples) | Local Cancun call-frame bracket; excludes transaction and calldata cost |
| A full `PQAccount` action costs 476,717 gas (LMS), 1,430,800 (ML-DSA-44) and 1,443,306 (composite) | Verified | Sepolia receipts | One receipt each under Sepolia's gas rules on 2026-12-08 |
| LMS H10/W4 verification peaks at 2,432 bytes of EVM memory | Qualified | `evidence/memory.json`, `memory-examined.json` (108 checks) | Sampled inputs, verifier frame only |
| The ML-DSA-44 core peaks at 33,440 bytes of EVM memory | Qualified | `evidence/mldsa-memory.json` (33 checks) | Two sampled inputs, core root frame only, helper calls excluded; not a worst-case bound |
| Static analysis passes | Qualified | `evidence/static-analysis.json`, `mldsa-static-analysis.json` | Reviewed findings remain listed; Slither does not check cryptographic correctness |
| The test suite detects injected bugs | Qualified | 7 Solidity mutants, all detected, including removing the gas pre-check, not signing `callGas` and forwarding all gas (`evidence/solidity-mutations.json`, 0.2.0, 2026-12-08); 7 examiner mutants | Small, hand-picked mutant sets |
| The examiner is independent | Qualified | `examiner/` written from RFC 8554 without importing project code | Written by a different AI agent in the same project, not an external party |
| The website's browser LMS signer follows RFC 8554 | Verified | Rebuilds RFC Test Case 2 keys and signatures byte for byte (`demo/src/lib/lms/lms.test.ts`); byte-identical to lms-go on all 32 leaves of a fixture key (`signer/internal/hbs/browser_test.go`); accepted by the Solidity verifier and the Python examiner, five altered cases rejected (`test/BrowserSigner.t.sol`) | H5 and H10 trees; demo code, not custody |
| The playground never reuses a browser key's leaf | Qualified | Leaves reserved before signing, one request at a time in a Web Worker, no persistence (`lms.test.ts`, `signer-protocol.test.ts`) | One tab's worker memory; page scripts cannot read the key but could ask it to sign ([PLAYGROUND.md](PLAYGROUND.md)) |
| The sponsored relay pays only for its two allowed actions | Verified (finite) | `demo/server/sponsor.test.ts` (26 tests: every refusal sends nothing; repeats and races send once; five-action limit holds) | Model RPC in tests; per-address limits are best effort |
| A visitor can create an account, increment it and see refusals from the website | Qualified | End-to-end runs on a local Sepolia fork with the real LMS verifier, including the production build under its CSP and interrupted sessions ([PLAYGROUND.md](PLAYGROUND.md)) | Fork only until the factory is deployed on Sepolia |
| Professionally audited | **Not claimed** | — | No audit has been commissioned ([AUDIT_READINESS.md](AUDIT_READINESS.md)) |
| Formally verified | **Not claimed** | — | No formal proofs |

## Corrections made in this release

These statements in earlier documentation were wrong or stale and have been fixed:

- Test counts disagreed across documents (38, 43 and 46 Solidity tests; "two SDK
  tests"). Current counts come from the release evidence file.
- `PERFORMANCE.md` said valid fixtures covered 9 of 20 parameter pairs, which was
  superseded by the sparse/complete-tree coverage corpus (20 of 20).
- A package review still said a packaging blocker was "pending"; it had been fixed.
- The integration guide described ML-DSA tooling and a Node-only root entry that the
  package no longer ships.
- "Independent examiner" is now qualified as a separately written AI-authored
  implementation.
- The Solidity test signer's claim to reproduce RFC Test Case 2 was untested; it is
  now a test.
- Docs told installed users to build the signer, and create keys, inside
  `node_modules`; they now build into the project.

## Evidence files

All files are under `evidence/` unless noted. "Historical" files record a past run
and must not be regenerated in place.

| File | What it records | Produced by | Run |
| --- | --- | --- | --- |
| `sepolia.json`, `sepolia-replay.json`, `sepolia-examined.json` | 0.2.0 account: live H10/W4 action, mined replay refusal, 50-check examination | `npm run demo:sepolia -- --reuse-verifier=…`, `--replay-proof`, `examiner/live.py` | Historical, 2026-12-08, source `1871716` plus the script changes committed in `2f81530` |
| `sepolia-deployment-progress.json`, `local-deployment-progress.json` | Resume markers for the deployment script | `scripts/demo/demo.ts` | Overwritten by each run |
| `local*.json` | Disposable local-chain demo and key rotation: 37 + 24 + 34 examiner checks, 0 mismatches | `make reproduce` | 0.2.0 account, 2026-12-08; overwritten by each run |
| `lifecycle*.json` | Nine local signing/submission failure scenarios, 105-check examination, two evidence-substitution controls | `make verify-lifecycle` | 0.2.0 account, 2026-12-08 |
| `mldsa-local.json`, `mldsa-local-examined.json` | Local LMS → ML-DSA-44 → LMS migration, 119-check examination | `make verify-mldsa` | 0.2.0 account, 2026-12-08 |
| `solidity-mutations.json` | Seven Solidity mutants, all detected by the test suite | `scripts/analysis/mutations.py` | 0.2.0 account, 2026-12-08 |
| `mldsa-sepolia.json`, `mldsa-sepolia-examined.json` | One account LMS → ML-DSA-44 → composite on Sepolia; 103-check examination | `scripts/mldsa/mldsa-sepolia.ts`, `examiner/mldsa_sepolia.py` | Historical, 2026-12-08, source `1871716` plus the files committed in `38b7b9d` and `2e2a0b7` |
| `lms-gas.json`, `performance-*.json` | Gas measurements | `forge test`, `scripts/analysis/performance-report.py` | Local Cancun |
| `memory*.json`, `mldsa-memory*.json` | Sampled EVM memory peaks | `make verify-memory` | Local Cancun, 2026-12-07 |
| `parameter-coverage.json` | 882 coverage checks | `examiner/coverage.py` | Regenerated by `make verify` (deterministic) |
| `static-analysis.json`, `mldsa-static-analysis.json` | Slither 0.11.5 scans and finding review | `make verify-analysis` | Regenerated for 0.2.0 |
| `mldsa-vectors.json` | ML-DSA-44 NIST and derived vectors across three implementations | `make verify-mldsa` | 2026-12-07 |
| `source-provenance.json` | Bedrock source hashes for the port | maintainer | Historical |
| `history/v0.1.0/` | Every record made with the 0.1.0 account (no signed gas): the 2026-12-06 Sepolia run, Zama FHE run, local demo, lifecycle, ML-DSA local migration, OpenZeppelin, mutations, release and package checks | various | Historical; see its README. They stay valid for the 0.1.0 contracts only |
| `examiner/results.json` | 1,087 RFC/differential/parser checks | `examiner/check.py` | Regenerated by `make verify` (deterministic) |

Older files keep the counts and environment of the run that produced them. Git
history holds earlier versions of regenerated files.
