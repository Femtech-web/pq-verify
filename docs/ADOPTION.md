# Adoption requirements and unresolved product questions

Assessed 2026-12-07 against primary interface/framework specifications and this repository's actual evidence. No developer interviews or outreach were performed. Rand's request is a research lead, not an established customer specification, procurement commitment, or proof of market demand.

Follow-up: a pinned OpenZeppelin 5.5.0 direct-relay account/signer/ERC-7821
example and experimental seed-registered ML-DSA-44 verification/migration now
pass local gates. See OPENZEPPELIN.md and MLDSA.md. No ERC-4337 canonical-mempool,
Safe, hardware-custody or external-adoption result follows. The route table
below records the initial assessment snapshot.

Deployment budgeting must distinguish the actual fork's gas dimensions.
[EIP-8037](https://eips.ethereum.org/EIPS/eip-8037) separately meters state
creation; its total transaction gas limit differs from the regular-execution
cap in EIP-7825. A local Cancun helper/blob deployment cannot be priced from
bytecode size alone or rejected solely because repriced total gas exceeds the
older single-dimension cap. No ML-DSA Sepolia deployment is established here.

## Simple explanation

The verifier is a new kind of lock. An application also needs a safe way to keep its key, decide what the key may open, replace it, pay for failed attempts, and inspect the result. A lock that works in our demonstration is useful evidence. Another wallet accepting that lock is a separate integration that must pass its own rules.

## What an adopter can actually use

| Integration | Current status | Acceptance still needed |
| --- | --- | --- |
| Ordinary Ethereum contract calling the LMS/HSS adapter | Implemented verifier boundary; real LMS account and isolated FHE demonstrations | Application-specific key registration, digest scope, replay policy, gas limits and review |
| OpenZeppelin ERC-7913 signer | Interface matches; no OpenZeppelin runtime integration was established by the original demo | Version-pinned integration tests through `SignatureChecker`/`SignerERC7913`, including invalid/malformed inputs and signer rotation |
| Safe contract owner or module | Architectural route only | Purpose-built contract-signature or module adapter; correct Safe transaction hashing/thresholds, key lifecycle, failure handling and audit |
| ERC-4337 canonical mempool | Not implemented by `PQAccount`; its `execute` method is not `validateUserOp` | EntryPoint/account/factory/paymaster integration, simulation traces, validation-data convention, actual bundler gas and encoded-size checks |
| Future ML-DSA or SLH-DSA signer | Common boundary can accommodate them; no implemented support claimed | Exact standardized implementation, prepared-key trust where relevant, vectors, gas, tooling, migration policy and review |
| Production stateful signer | Development software exists | Approved hardware/key custody, monotonic state protection, backup/device-migration and recovery procedures |

[ERC-7913](https://eips.ethereum.org/EIPS/eip-7913) supplies the `verifier || key` boundary and exact success magic. It does not establish that the chosen key is authorized or manage one-time signing state. [OpenZeppelin's account guide](https://docs.openzeppelin.com/contracts/5.x/accounts) explicitly recommends supplying a verifier through its generalized signer. This is a supported extension point, not evidence that OpenZeppelin has adopted this project.

## Concrete constraints that affect algorithm choice

The [ERC-7562 canonical-mempool specification](https://eips.ethereum.org/EIPS/eip-7562) sets a 500,000 verification-gas ceiling and 8,192-byte packed/ABI-encoded UserOperation ceiling; validation slack and the remaining operation also consume budget. Its validation opcode/storage rules must be tested with the actual account. Large signatures are a constraint even if bare verification is cheap. Local consequences:

- LMS H10/W4's measured adapter execution near 176k gas and 2,508-byte signature leave a possible budget, but do not prove a complete UserOperation will fit.
- H10/W8's measured 1.09–1.59M adapter execution exceeds that canonical validation budget. Direct relayed calls are a different execution route.
- RFC 8554 W1 signatures are 8,684–9,324 bytes for H5–H25, exceeding the UserOperation size ceiling before account/factory/paymaster fields. They can still be valid signatures and fit ordinary transactions.
- Philogy's benchmark signature is 9,216 bytes. Its lower bare execution cost does not automatically make its Safe or account flow canonical-mempool compatible.
- The assessed ML-DSA-44 candidate's upstream verification figure exceeds 500k; it also requires prepared-key code and a helper. No acceptance follows from a common interface alone.
- HSS size and work grow with every authenticated child key. An HSS configuration must fit the complete operation, not just a single LMS level.

These are feasibility checks and inferences from published limits plus local evidence, not successful bundler simulations. [ERC-4337](https://eips.ethereum.org/EIPS/eip-4337) treats signature bytes as account-defined and requires validation/execution separation, simulation and preverification payment. Its gas/data overheads and actual bundled position must be included. `PQAccount` remains an ordinary relayed reference contract; retrofitting its timestamp check unchanged into canonical validation would require checking ERC-7562's environment restrictions. An alternative mempool is a separate compatibility and infrastructure choice.

The runtime code-size ceiling is 24,576 bytes under [EIP-170](https://eips.ethereum.org/EIPS/eip-170). The current EIP-7825 per-transaction cap is 16,777,216 gas where [that fork rule applies](https://eips.ethereum.org/EIPS/eip-7825). Neither limit grants a fixed share of a block or guarantees inclusion. Our historical Cancun-local measurements and actual newer-fork Sepolia receipts are deliberately separate. See `PERFORMANCE.md` and `BENCHMARKS.md`; no unlimited throughput or universal acceptable gas price is asserted.

[Safe modules](https://docs.safe.global/advanced/smart-account-modules) can execute transactions through the enabled-module route. A module carries authority and needs its own policy review; it is not sufficient to deploy an ERC-7913 verifier and call it a Safe integration. Whether an adopter needs a required contract owner, an optional signer, a recovery module, or a daily spending path changes the security and usability design.

## Operational and audit blockers

The adopter must specify who owns registration and rotation, which immutable verifier deployments/parameter sets are approved, what happens to pending instructions during migration, who funds submission failures, and how an examiner obtains historical data. A software counter and local lock cannot prevent a cloned or fully rolled-back key directory from signing twice with one leaf. [NIST SP 800-208](https://csrc.nist.gov/pubs/sp/800/208/final) and [RFC 10033](https://www.rfc-editor.org/info/rfc10033/) are the key-management baseline; development tooling must not be marketed as compliant production custody.

Application signatures do not replace host-chain consensus, the relayer's native transaction authentication, or Zama decryption authentication. A valid signature is not authorization unless the application checks the expected signer and scoped instruction. Accept only exact success magic; bound gas and reject unsupported parameters before expensive work when application policy permits. Share immutable verifier code across accounts, while keeping authority and replay state per account. A verifier service with mutable global signer storage would add a mass-invalidation surface and is unnecessary here.

An external audit scope should include the exact compiler/settings and source revision, parsing and hash mathematics, adapter failure handling, complete account policy, migration/replay semantics, signer crash/rollback boundaries, SDK encodings, and every supported parameter claim. The reviewer needs official vectors, an independent implementation, negative/mutation controls and reproducible cost evidence. The intended deployment and custody assumptions must be explicit. An audit provider, fee, completion date, production approval and accepted residual risks require an actual professional engagement; none is inferred from our AI review or passing tests.

## Questions to validate with stakeholders — not sent

**Zama**

1. Which concrete action needs post-quantum authorization first: a user account, governance, coprocessor attestation, or recovery? Which components must remain interoperable with the existing SDK and ACL?
2. Is a standardized stateful LMS/HSS implementation acceptable, or is stateless signing a requirement? Is any signature scheme/parameter set already selected?
3. What are the actual execution, calldata, deployment and operational budgets, and the required professional audit scope? Is a scoped library contribution more useful than a new account?

**OpenZeppelin maintainers**

4. Which released signer/account interfaces and EntryPoint version should a proposed verifier target? What malformed-input, revert and gas-cap behavior is expected?
5. What evidence and independent review would be required to consider an additional hash-based verifier? Is HSS interoperability useful, and what parameter policy should an application enforce?
6. How should stateful hardware signers, key rotation and pending-operation invalidation be exposed without putting signer operations into a stateless verifier?

**Wallet and Safe/application developers**

7. Is the first use case routine spending, a rarely used recovery authority, multisignature coauthorization, or a policy module? Which exact framework versions are deployed?
8. Which bundlers/paymasters and maximum encoded operation sizes must work? What costs and latency would actually be acceptable, rather than what a benchmark author assumes?
9. Can users provision a nonexportable stateful key and migrate devices safely? Who supplies transactional state protection, backup recovery, capacity warnings and rotation?
10. What should happen to already signed but unmined actions when a key rotates, a relayer drops a transaction, or the old signing device is lost? What recovery trust is acceptable if the old key is unavailable?

**Ethereum account-abstraction and cryptography researchers**

11. Which candidate signatures should be measured under current execution rules and proposed native support, and which security assumptions/standards versions matter most?
12. Does the actual verifier validation trace satisfy canonical ERC-7562 rules through a released account implementation? Are broader HSS/W8 uses practical only outside canonical validation?
13. What independent parameter vectors, parser adversarial cases and production signing-state models are missing before professional cryptographic review?

Answers should decide future work. No new generic registry, distributed signing service, account standard implementation, or extra algorithm should be added solely to imply adoption.
