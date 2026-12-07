# Review records

These are engineering reviews carried out during development by AI agents that
did not write the code under review. They are kept because their findings and the
fixes that followed are useful to future reviewers. **None of them is a
professional security audit**, and their counts and statuses describe the code as
it was on the review date.

| Record | Scope | Outcome |
| --- | --- | --- |
| [2026-12-06 core review](2026-12-06-core-review.md) | LMS/HSS Solidity, `PQAccount`, Go signer; wrote the Python examiner | No critical defect found; coverage gaps listed |
| [2026-12-07 FHE review](2026-12-07-fhe-review.md) | Zama example contract, live client and examiner | No critical authorization or ACL defect found in the reviewed scope |
| [2026-12-07 SDK lifecycle review](2026-12-07-sdk-lifecycle-review.md) | Authorization, migration, signing and submission helpers | Migration race (LC-R1) and others found and fixed |
| [2026-12-07 ML-DSA review](2026-12-07-mldsa-review.md) | ML-DSA adapter, registration, migration, examiner | Findings fixed; trusted-registration boundary confirmed |
| [2026-12-07 package consumer review](2026-12-07-package-consumer-review.md) | First packed archive | Found a missing `dist/` build; **resolved** (`prepack` builds it) |
| [2026-12-07 invariant review](2026-12-07-invariant-review.md) | Verifier, adapters, account, SDK digest, keystore | Relayer gas griefing (**open**), keystore closed-handle misuse (**fixed**) |
| [2026-12-07 outsider installation review](2026-12-07-outsider-install-review.md) | npm tarball and its documentation | 15 documentation and packaging problems, all resolved |

Paths in these records refer to the layout at the time. Since then
`docs/SECURITY.md` became `docs/THREAT_MODEL.md`, the ML-DSA adapter moved to
`contracts/experimental/`, `examples/consumer` became `examples/standalone`, and
scripts moved into purpose folders under `scripts/`.
