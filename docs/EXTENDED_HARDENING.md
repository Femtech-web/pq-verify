# Extended engineering gates

December 7, 2026. The five requested follow-ups now have concrete local code and
evidence. Existing LMS/HSS core/account settings and historical Sepolia/FHE
receipts remain unchanged. No public release, outreach or audit was commissioned.

| Requested work | Actual result | Boundary |
| --- | --- | --- |
| Broader LMS/HSS coverage | 20 pairs at first/middle/last leaf; eight complete H5/H10 cases; HSS depths 1–8; 882 independent checks and three Solidity tests pass | Tall new paths are sparse/root-consistent, not complete honest H25 keys; not every HSS combination |
| Peak memory | Actual deployed LMS/HSS frames with 108 checks, plus ML-DSA core-frame valid/late-invalid at 33,440 bytes with 33 checks; all pass | Sampled local Cancun paths, not global worst-case, process RAM or throughput; ML-DSA helper memory excluded |
| Static analysis | Pinned Slither gates include the new adapter and isolated ML-DSA core; 13 root and 21 informational core findings reviewed, none unreviewed/stale; real vulnerable-transfer control detected | Findings remain visible; assembly/raw-helper math and provenance are not proved |
| Account framework | Real pinned OpenZeppelin 5.5.0 account/signer/checker/ERC-7821 executor; 13 boundary tests and 13 mined outcomes pass | Direct relay only; untested UserOperation path disabled; no bundler/Safe claim |
| ML-DSA | Pure ML-DSA-44, empty context; immutable per-key adapter; seed-bound registration and independently derived prepared bytes; 25 official KeyGen + 34 official signature + 13 derived cases; seven Solidity tests; ten mined migration outcomes and 119 public checks pass | Trusted local registration; bypassing it is demonstrably unsafe. No production custody, public-chain ML-DSA transaction or professional assurance |

**What we built:** More lock-setting tests, actual memory measurements, a
repeatable warning checker, an existing-framework example and a tested route to
a second standardized signature family.

**Like I'm five:** We tried more ticket books, measured the checker's desk,
fitted the lock into an existing door and moved authority to a different kind of
key. We deliberately tried fake lock records too.

**Why it matters:** A common interface, successful compiler or claimed gas figure
does not establish these engineering properties.

**How it connects:** The existing core/account responsibilities stay separate.
ML-DSA uses an isolated via-IR build; the LMS build is unchanged. The framework
is an example, not a new required dependency or service.

**Relevant code/evidence:** PARAMETER_COVERAGE.md, MEMORY.md, STATIC_ANALYSIS.md,
OPENZEPPELIN.md and MLDSA.md contain exact paths, commands and limitations.
MLDSA_REVIEW.md preserves separate findings and inspected fixes. Public results
are under `evidence/`.

**How we proved it:**

```sh
make setup-mldsa
python3 -m pip install -r tools/static-analysis-requirements.txt
make verify-extended
```

Run without `-j`: compiler/static-analysis outputs are shared. The target runs
root correctness/race/SDK checks, independent coverage, static gates, ML-DSA
references/EVM/local migration, the actual packed OpenZeppelin consumer and
streamed memory profiling. A final package gate checks the exact archive payload,
all 14 upstream pins, fresh installed-key provisioning/signing against independent
PQClean C verification and a fixture-free installed-core build matching the tested
bytecode (17 checks, zero mismatches; `evidence/mldsa-package.json`).
Initial dependency setup needs network; loopback
chains may need sandbox permission. Official re-fetching is optional and checks
fixed revision/hash pins. Runners create fresh ignored local keys.

**What remains:** Professional review and production custody remain external.
Complete honest tall trees, all HSS combinations, production HSS signing, full
bundler routes and formal proofs are not established. Upstream's Keccak core
generator is unavailable; pins and behavior cannot manufacture provenance.
Private seed binding/entropy remains trusted-host evidence, not public proof.
Bypassing the mandatory validator can install a forged ML-DSA blob; the passing
unsafe-setup negative control keeps that real boundary explicit.
