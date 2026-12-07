# Evidence for v0.1.0 (pre-fix PQAccount)

These files were recorded against the **first** `PQAccount` (git tag `v0.1.0`,
EIP-712 domain version `"1"`), before the relayer gas-griefing fix. They are kept as
the historical record and are not evidence for the current contract.

That account does not sign a gas amount. A relayer can starve a target that catches its
own failures while the instruction is still consumed (`docs/reviews/2026-12-07-invariant-review.md`,
reproduced in `test/GasGriefing.t.sol` against `test/controls/PQAccountV1.sol`). The
current account signs `callGas` and checks it before the call.

| Files | What they record |
| --- | --- |
| `sepolia*.json` | The 2026-12-06 Sepolia deployment (verifier `0xbc85…4Ac4`, account `0xe5Fd…5470`, counter `0x9200…9515`), the authorized 0 → 42 action, the mined replay refusal, the 48-check examination and its 2026-12-07 re-examination |
| `zama-*.json` | The Zama FHE example run through that account |
| `local*.json` | The last local reproduction with the v1 account (source `3efdc85`) |
| `lifecycle*.json`, `mldsa-local*.json`, `openzeppelin.json` | Local lifecycle, ML-DSA migration and OpenZeppelin runs with the v1 account |
| `performance.json`, `performance-account.json`, `solidity-mutations.json` | Measurements and mutation controls that included the v1 account |
| `release-0.1.0.json`, `extended-validation.json`, `release-package.json`, `consumer-final.json`, `mldsa-package.json` | Release-candidate records for v0.1.0 and earlier archives |

The verifier contract and its cryptography did not change, so verifier-only evidence
(gas per parameter set, memory, vectors, coverage) stays current in `evidence/`.

To re-examine the v1 Sepolia action including the deployed-bytecode check, run the
examiner from a checkout of tag `v0.1.0`; the current source intentionally no longer
matches that bytecode. Without `--check-runtime`, the current examiner still verifies
the v1 digest, signature, receipts, state and refusals.
