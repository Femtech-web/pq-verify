# Security boundaries

Experimental software. No professional audit, formal proof, or production-funds approval. A separate AI reviewer wrote an independent examiner and preserved findings in REVIEW.md; that is a different assurance level.

The experimental ML-DSA-44 adapter requires **trusted-client seed-bound
registration**. Its constructor pins key/blob/core bytes but cannot prove their
derivation. Bypassing the validator can install a forged blob; a negative control
demonstrates that real risk. See MLDSA.md and MLDSA_REVIEW.md. The helper's original
core generator is unavailable upstream; pins and behavioral checks do not repair
that provenance gap. Current follow-up assurance is in EXTENDED_HARDENING.md.

## Threat model

The adversary can control the relayer, reorder or withhold instructions, change calldata, present malformed signatures, replay transactions, invoke targets directly, and attempt cross-chain/account reuse. It cannot be assumed to control the owner's uncompromised private signing key or the selected immutable verifier. Blockchain consensus, RPC honesty, account deployment choices, compiler correctness and target-contract behavior remain dependencies.

| Boundary | Enforced property | Limit |
| --- | --- | --- |
| Cryptographic core | Exact RFC lengths/types, key/message/signature binding, Merkle root comparison | Finite tests are not proof; full supported matrix not independently covered |
| ERC-7913 adapter | Exact raw 32-byte message, canonical key formats, correct magic | Stateless; cannot detect previous signatures or key cloning |
| Reference account | Chain/account/target/value/calldata/nonce/deadline/signer/epoch scope | Owner can authorize a harmful action or unsafe replacement verifier |
| Relayer | No signing-key authority; cannot change a signed instruction | Can copy, front-run the same intended action, censor, or waste its own fees |
| Signing state | Process locking, serialized handle access, durable reservation, cached retries | Full rollback/cloned seed/malicious filesystem remain unsafe |
| Successor signer | Onchain rotation requires current authority; epoch invalidates old instructions. SDK checks approved runtime and exact destination-key acceptance | Client policy/proof can be bypassed by the owner; wrong key or unsafe verifier can lock out or compromise the account |
| SDK preparation | Entry-time action/destination/policy snapshots, strict inputs and current chain/nonce/epoch checks | Numbered-block RPC observation is not atomic across reorgs or a finality guarantee |
| Optional outbox | Exact signed envelope persisted before broadcast; same-byte retries, canonical receipt/context rechecks | Operator-provisioned durable local directory and trusted RPC/filesystem; no signing, replacement policy or application-result proof |
| Host Ethereum | Ordinary contract execution | Native relayer signature and chain consensus are not made post-quantum |
| Zama | Isolated live encrypted update; exact public ACL/runtime/receipt checks and operator viewer decryption | Underlying proof/KMS/coprocessor cryptography and private plaintext are not independently established by public examination |

The cryptographic core relies on the RFC 8554 assumptions for domain-separated SHA-256 message, chain and Merkle hashing, together with one-time leaf use. Account scope binding also relies on Ethereum Keccak-256 in EIP-712. These assumptions and finite implementation checks do not prove future cryptanalytic security.

LMS must never sign different messages with the same one-time leaf. Account nonces reject repeated authorizations but do not solve that requirement. Even a rejected or unmined signature can expose a leaf; never reset state because a transaction failed. The software signer is not SP 800-208 compliant hardware. See [NIST SP 800-208](https://csrc.nist.gov/pubs/sp/800/208/final) and signer/README.md for precise operational limits.

Do not use the deterministic Solidity test signer or public RFC example seeds for real accounts. They exist only to generate repeatable tests. The CLI creates fresh development keys from OS randomness and keeps them in ignored local directories. Do not copy a live LMS key directory, restore its old state, or use the same seed in two signer instances.

The generic account intentionally does not claim ERC-4337 bundler compatibility or ERC-1271 message-signing behavior. The stored signer pair is ERC-7913 compatible. An application may use the standalone adapter without this reference account.

## Parameter and evidence limits

The LMS parser implements SHA-256 M32 types 5..9 (H5, H10, H15, H20, H25) and LMOTS N32 types 1..4 (W1,W2,W4,W8). HSS accepts 1..8 levels using those types. The development signer exposes only H10/W4 with 1024 leaves, including 8 reserved for rotation. H5 fixtures are useful RFC compatibility tests but do not imply the complete SP800208 operational profile. No H25 honest generated tree or exhaustive HSS-level matrix is currently demonstrated. Runtime cost is parameter-dependent and high-cost cases can exhaust caller gas.

## Audit preparation

Preserve exact compiler settings, source commits, dependency locks, pinned official fixtures, differential comparisons, negative controls and gas receipts. Review cryptographic parsing/assembly, authorization scope, signer crashes/concurrency, backup policy, and successor-verifier selection separately. Resolve material findings before claiming a milestone. A professional review must include the signer operational model and application policy, not just a Solidity verifier file.

Four selected Solidity mutations and seven independent mathematical mutations are detected; that is finite evidence. Broader vectors now cover every parser pair and HSS depth with sparse/full-tree labels, and source-bound static-analysis gates pass. Exhaustive coverage, all honest tall trees, every HSS combination and practical formal proofs remain open. The fair bare-verification baseline has passed; an equivalent complete-account comparison remains separate. See EXTENDED_HARDENING.md for current gates and AUDIT_READINESS.md for the uncommissioned audit stage.
