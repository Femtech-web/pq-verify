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
| A relayer cannot degrade a signed action | **Not met** | Independent review counterexample: a target that catches an out-of-gas inner call can be starved while `execute` succeeds ([invariant review](reviews/2026-12-07-invariant-review.md)) | Open issue; affects only targets that swallow failures. Fix needs a signed gas field |
| Replayed instructions are rejected | Verified | Mined Sepolia replay `0x4b72…cfbf` reverted with `InvalidNonce()`; account tests | — |
| The SDK digest equals the contract's | Verified | `test/sdk/compat.test.ts` (known answer from the live account); live examiner recomputes it in Python | — |
| A real LMS signature authorized a Sepolia state change | Verified | `evidence/sepolia.json`, `sepolia-examined.json` (48 checks), re-examined 2026-12-07 with identical output (`sepolia-reexamination-2026-12-07.json`) | One action; deployed 2026-12-06 |
| The deployed Sepolia bytecode matches the current source | Verified | `--check-runtime` in the 2026-12-07 re-examination | Trusts the local compiler |
| Signer rotation requires the current key and invalidates old instructions | Verified | `test_verifierSubstitutionRequiresOldSignerAuthorization`, `test_rotationAwayAndBackDoesNotRevivePresignedInstruction`, local rotation evidence | — |
| Migration to a new key or algorithm is safe | Qualified | SDK `prepareSignerRotation` checks an approved verifier list and a new-key proof (`test/sdk/safety.test.ts`) | The contract does not enforce these checks; an owner can still install a bad key or verifier |
| The signer never reuses a leaf | Qualified | `signer/internal/keystore` tests: OS processes, crashes at each stage, journal corruption, final-capacity races, closed handles, conflicting journal records | One directory on one machine; copied or rolled-back state can reuse leaves (deliberate residual tests). A closed-handle misuse found in review was fixed in this release |
| LMS/HSS verification agrees with an independent implementation on adversarial inputs | Verified (finite) | Invariant review: 4,867 differential inputs across all 20 pairs, H5–H25 and HSS 1–8, 0 mismatches; 3,000-run no-revert fuzzing; 300 random SDK/contract digests equal | AI-assisted review, not an audit |
| The npm package installs and works outside the repository | Verified (local tarball) | `scripts/release/check-package.mjs` → `evidence/release-0.1.0.json` | Registry install is checked only after publication |
| The SDK root is browser-safe | Verified | Import-graph checks in `test/sdk/compat.test.ts` and the package check; production Vite build of `demo/` | — |
| OpenZeppelin `Account` + `SignerERC7913` works with the LMS verifier | Qualified | `examples/openzeppelin` (13 Foundry tests, 13 mined local outcomes), `evidence/openzeppelin.json` | Direct relay on local Anvil; UserOperation path disabled; no bundler or Safe |
| The Zama example authorizes an encrypted update with LMS | Qualified | Sepolia tx `0x1f23…b71d`, `evidence/zama-sepolia-examined.json` (100 checks) | Decryption result is an operator observation; says nothing about Zama's own cryptography |
| ML-DSA-44 verification passes NIST vectors | Experimental | 25 ACVP KeyGen + 34 sigVer cases agree across EVM, `dilithium-py` and PQClean (`evidence/mldsa-vectors.json`) | Trusted seed-bound registration required; helper generator provenance gap ([MLDSA.md](MLDSA.md)) |
| LMS → ML-DSA-44 → LMS account migration works | Experimental | `evidence/mldsa-local.json`, `mldsa-local-examined.json` (119 checks) | Local Anvil only; no public-chain ML-DSA transaction |
| H10/W4 verification costs about 176k gas | Qualified | `evidence/lms-gas.json` (32 samples) | Local Cancun call-frame bracket; excludes transaction and calldata cost |
| A full `PQAccount` action costs 472,002 gas | Verified | Sepolia receipt | One receipt under Sepolia's gas rules on 2026-12-06 |
| LMS H10/W4 verification peaks at 2,432 bytes of EVM memory | Qualified | `evidence/memory.json`, `memory-examined.json` (108 checks) | Sampled inputs, verifier frame only |
| The ML-DSA-44 core peaks at 33,440 bytes of EVM memory | Qualified | `evidence/mldsa-memory.json` (33 checks) | Two sampled inputs, core root frame only, helper calls excluded; not a worst-case bound |
| LMS verification is cheaper in calldata, costlier in execution, than Philogy's Lamport verifier | Qualified | `docs/BENCHMARKS.md`, `evidence/philogy-bare-gas.json` | Bare verification only, same compiler settings |
| Static analysis passes | Qualified | `evidence/static-analysis.json`, `mldsa-static-analysis.json` | Reviewed findings remain listed; Slither does not check cryptographic correctness |
| The test suite detects injected bugs | Qualified | 4 Solidity mutants (`evidence/solidity-mutations.json`), 7 examiner mutants | Small, hand-picked mutant sets |
| The examiner is independent | Qualified | `examiner/` written from RFC 8554 without importing project code | Written by a different AI agent in the same project, not an external party |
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
| `release-0.1.0.json` | Release-candidate gates, package tarball hash and outsider install checks | maintainer | current |
| `sepolia.json`, `sepolia-replay.json`, `sepolia-examined.json` | Live H10/W4 action, mined replay refusal, 48-check examination | `npm run demo:sepolia`, `examiner/live.py` | Historical, 2026-12-06, source `54b2a48` (uncommitted changes recorded in the file) |
| `sepolia-reexamination-2026-12-07.json` | Same examination rerun against current sources | `examiner/live.py` | 2026-12-07 |
| `sepolia-deployment-progress.json` | Resume marker for the Sepolia deployment script | `scripts/demo/demo.ts` | Historical |
| `zama-sepolia*.json`, `zama-examiner-controls.json` | Live FHE authorization and 100-check examination | `examples/zama` | Historical, 2026-12-07 |
| `local*.json` | Latest disposable local-chain demo and rotation | `make reproduce` | Overwritten by each `make reproduce` |
| `lifecycle*.json` | Nine local signing/submission failure scenarios, 105-check examination | `make verify-lifecycle` | Historical, source `309c2ff` |
| `lms-gas.json`, `performance*.json`, `philogy-*.json` | Gas measurements | `forge test`, `scripts/analysis/performance-report.py` | Local Cancun; `performance.json` binds source `cd9ceca` |
| `memory*.json`, `mldsa-memory*.json` | Sampled EVM memory peaks | `make verify-memory` | Local Cancun, 2026-12-07 |
| `parameter-coverage.json` | 882 coverage checks | `examiner/coverage.py` | Regenerated by `make verify` (deterministic) |
| `static-analysis.json`, `mldsa-static-analysis.json` | Slither 0.11.5 scans and finding review | `make verify-analysis` | Regenerated for this release |
| `solidity-mutations.json` | Solidity mutation controls | `scripts/analysis/mutations.py` | Historical |
| `mldsa-vectors.json`, `mldsa-local*.json` | ML-DSA vectors and local migration | `make verify-mldsa` | Historical, 2026-12-07 |
| `openzeppelin.json` | OpenZeppelin example outcomes | `make verify-framework` | Historical, 2026-12-07 |
| `source-provenance.json` | Bedrock source hashes for the port | maintainer | Historical |
| `extended-validation.json` | Summary of `make verify-extended` at `cd9ceca` | maintainer | Superseded by `release-0.1.0.json`; its report hashes refer to files at `c091196` |
| `release-package.json`, `consumer-final.json`, `mldsa-package.json` | Pre-release package archives that included docs and ML-DSA tooling | maintainer | Superseded: that package layout is no longer shipped |
| `examiner/results.json` | 1,087 RFC/differential/parser checks | `examiner/check.py` | Regenerated by `make verify` (deterministic) |

Older files keep the counts and environment of the run that produced them. Git
history holds earlier versions of regenerated files.
