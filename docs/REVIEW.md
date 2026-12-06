# Independent AI-assisted review

Date: 2026-12-06. Reviewer: a separate AI agent that did not implement the Solidity cryptographic core, reference account, or Go signer. This is not a professional third-party audit, formal verification, or production-security approval.

## Review method and evidence

The reviewer wrote `examiner/rfc8554.py` independently from [RFC 8554 algorithms 4b, 6a and 8](https://www.rfc-editor.org/rfc/rfc8554.html). It imports neither the Solidity implementation nor the Go signer. The fixture runner compares RFC Appendix F and pinned Trail of Bits lms-go corpus verdicts, adds malformed HSS and parser controls, and records the exact fixture hashes in `examiner/results.json`. The current run passes 1,087 checks with zero mismatches. Seven deliberately introduced mathematical defects in an in-memory copy of the examiner are detected by the published RFC control.

The reviewer manually checked Solidity decoding boundaries, supported types, big-endian fields, coefficient/checksum handling, Winternitz chain bounds, hash domain tags, Merkle child ordering, HSS child-key binding, exact trailing-byte rejection, and SHA-256 precompile use. A matching independent implementation and finite vectors do not establish absence of implementation flaws. H25 and all eight HSS levels need stronger valid-vector coverage before equivalent validation claims are made across the full parser range.

The account review checks the policy separately from signature validity: EIP-712 domain includes current chain ID and account address; the action binds target, value, calldata hash, nonce, deadline, and the stored verifier/key; nonce advances before the external call; downstream failure reverts the whole operation; nested execution is rejected; rotation requires an old-authorized self-call and does not reset nonce. The account deliberately grants no authority to a relayer's own key.

## Findings and operational boundaries

| ID | Finding | Assessment and disposition |
| --- | --- | --- |
| R1 | Restoring the same verifier/key after rotating away can revive a previously signed, unused future-nonce instruction because the signing domain identifies only verifier/key and not rotation generation. | Medium if rotation is advertised to cancel all queued authorizations. Reported to implementer. Add a monotonically increasing signer generation to the signed scope, or explicitly retain the narrower semantics. Resolution pending final implementation review. |
| R2 | A journal record's filename/`Leaf` must equal the leaf embedded in its cached signature. Otherwise local corruption can misreport the consumed high-water mark. | Reported to signer implementer; require explicit embedded-index consistency checking. Resolution pending final implementation review. |
| R3 | Generic account nonces cannot prevent a signer from producing two different messages with one LMS leaf. | Residual architectural limit. Nonce/replay safety is distinct from one-time-key safety. Single authoritative signer state is mandatory; full-directory rollback or cloned seed remains unsafe. |
| R4 | Checking nonempty successor key and deployed verifier code does not establish algorithm strength, immutable behavior, valid parameter encoding, or ownership of successor key. | Residual migration policy boundary. Rotation is authorized by the old key, so a relayer cannot select a weaker verifier; the owner must inspect the destination and can still intentionally or accidentally lock out the account. Only immutable reviewed verifier deployments should be used. |
| R5 | The software signer does not satisfy hardware operational requirements of NIST SP 800-208. | Development-only limitation, to be disclosed. Filesystem locking and durable reservations do not prevent complete state rollback, private-key cloning, or hostile storage. |

## What this review has not established

No independent professional audit has been performed. No proof of resistance to all adversarial inputs or cryptanalytic attacks is claimed. `examiner/live.py` supplies read-only transaction/signature/state checks, but a live result requires an actual passing manifest; local fixtures cannot prove Sepolia deployment. Receipt checking trusts the RPC and does not prove source/runtime equivalence. No conclusions about encrypted input ACLs, decryption permissions, or Zama confidentiality can be drawn from ordinary signature verification tests. No fair Philogy gas comparison has been produced by this reviewer.

Before production use, obtain independent human cryptographic review, operational signer review with hardware state protection, application policy review, broader parameter vectors, and professionally scoped security audit. Preserve findings and rerun the affected tests after changes.
