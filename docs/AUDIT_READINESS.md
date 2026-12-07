# Professional audit and work we control

## Status and decision

A professional audit is **not commissioned, scheduled or completed**. It is a required external assurance stage before considering production funds, not a box that our own tests or AI review can mark complete. We are not treating it as silently skipped.

We control preparation, issue fixes, reproducible builds/evidence, release scope and responses to findings. Commissioning requires the owner's approved scope, budget, auditor selection and permission to contact/pay an external reviewer. No outreach, quote, payment or booking has been made. Preparing technical questions is not evidence of customer demand or professional validation.

Production LMS custody is a second external dependency. Filesystem tests cannot establish non-exportable hardware, resistance to cloned signers, malicious full rollback, physical compromise or SP 800-208 module compliance. We can define operational contracts and test failure behavior; we cannot manufacture those hardware assurances in a software repository.

## Proposed professional review scope

Freeze a specific candidate commit and build manifest. Review these responsibilities explicitly rather than auditing only a single Solidity file:

1. RFC 8554 parsing, supported parameters, LMOTS checksum/chains, Merkle/HSS binding, SHA-256 assembly/memory safety and canonical rejection behavior.
2. ERC-7913 return conventions and caller gas/DoS exposure; application key/verifier trust, exact authorization scope, nonce/epoch, execution rollback and migration.
3. Go state transitions, directory locking, actual process crashes, durable writes, journal integrity, backup/clone risks, exhaustion and recovery assumptions.
4. SDK/package boundary, digest conventions, raw transaction persistence, lost acknowledgements, dropped/replaced transactions, stale instructions, transport-error handling and release contents.
5. Isolated FHE caller/input-proof/ACL composition and its deployment/client evidence. This is not an audit of Zama's underlying FHE, MPC or KMS implementation.

Ask qualified reviewers whether they cover both cryptographic implementations and operational signing systems; identify any separate specialist scope required. Agree a threat model, severities, remediation/retest process, report rights, exact exclusions and publication terms before engagement. These are proposed procurement criteria, not a claim that an auditor has accepted them.

## Internal gates before asking for that engagement

| Gate | Acceptance evidence |
| --- | --- |
| Scope and supported profile are explicit | SECURITY.md, PERFORMANCE.md and precise unsupported matrix; no future-algorithm support claims |
| Build is reproducible | Pinned compiler/dependencies, source hashes and one-command checks |
| Real authorization is observable | Existing Sepolia standard/FHE manifests and independent public examination |
| Operational failure is exercised | SIGNER_OPERATIONS.md, SUBMISSION.md and combined local lifecycle evidence |
| Migration is explicit | Owner-approved deployment checks, destination-key acceptance and competing/stale-instruction tests |
| Consumer can actually integrate | Actual archive import/types/contracts/signer and clean package-only application exercise |
| Limits stay visible | Full rollback/cloning, sole-key loss, RPC/compiler trust, finality, framework and FHE-plaintext limits |
| Findings are preserved | REVIEW.md, FHE_REVIEW.md, INTEGRATION_REVIEW.md and new regression results |

Passing these gates means an audit candidate is better prepared. It does not establish that it is secure or professionally audited.

## Work still under our control

The five requested engineering follow-ups now pass local gates, detailed in
EXTENDED_HARDENING.md. Include the new per-key ML-DSA adapter, seed-bound trusted
registration, prepared bytes, exact helper/core runtime bindings and raw-helper
provenance gap in any professional scope. Passing these new tests does not
commission or replace that engagement. Complete parameter combinations, honest
tall trees, formal assurance and production custody remain separate limits.

Close genuine corruption, packaging, API, retry and lifecycle defects; measure late-invalid and repeated verification costs; validate clean adoption; publish precise operational guidance; expand missing parameter coverage where resources permit; and build a safely validated future ML-DSA integration when its independent gates can be met. Peak-memory profiling and full account-framework integrations remain separate evidence gaps until actually measured/tested.

External human adopter feedback, provider capacity and canonical-chain finality are not created by our test suite. We can prepare questions and integration artifacts without claiming those external results. See ADOPTION.md for questions awaiting the owner's approval before contact.
