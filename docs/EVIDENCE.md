# Evidence and milestone gates

Latest local follow-up: [EXTENDED_HARDENING.md](EXTENDED_HARDENING.md),
[MLDSA.md](MLDSA.md) and `evidence/{parameter-coverage,memory-examined,static-analysis,mldsa-static-analysis,mldsa-vectors,mldsa-local-examined,openzeppelin}.json`
add actual evidence for the five requested tasks. Older counts/pending entries
below remain point-in-time history; public-chain receipts are not rewritten as
new-algorithm evidence.

Historical live evidence dates from December 6, 2026; lifecycle update December 7.
This repository is separate from Bedrock and active Zama projects. No public
publishing or mainnet activity has occurred. New lifecycle work uses disposable
local keys and does not rewrite historical Sepolia evidence.

## December 7 lifecycle and adoption update

The full `make verify` suite passes: **43 Solidity tests, 23 SDK tests**, the Go
race suite, build/typecheck, 1,087 independent cryptographic fixture checks and
seven mathematical mutation detections. Signer tests include actual separate
processes, abrupt exits, corruption, final-capacity contention and deliberately
reproduced residual clone/full-rollback risks.

`make verify-lifecycle` produces **nine actual local mined outcomes** and a
separate **105-check examiner report with zero mismatches**. The examiner derives
the expected instruction/state sequence itself, binds both verifier deployments
and the fault target's exact source/runtime, recomputes scoped LMS/key-acceptance
digests, and checks historical state/receipt ordering. Controlled lost
acknowledgements and no-extra-leaf assertions remain producer-side observations.
Two selected public-evidence substitutions must be rejected by named checks;
tool/parser failures do not count as detection. See `evidence/lifecycle*.json`
and SCOPE_REVIEW.md for exact boundaries and commands.

The actual packed r3 library passed a fresh consumer's own application flow,
strict TypeScript check, shipped signer build and Solidity compilation. Its own
domain/nonce policy accepted one action and mined five refusals; it did not use
PQAccount or Zama. FRESH_CONSUMER.md preserves the archive hash, commands and
limits. INTEGRATION_REVIEW.md preserves the earlier real packaging failure.

PERFORMANCE.md records late-invalid/malformed/shared/full-account measurements
and missing tuple/level/memory coverage. AUDIT_READINESS.md explicitly leaves
professional audit uncommissioned. The following older counts and gas samples
describe their original runs; they are not the current lifecycle suite totals.

## Demonstrated on Ethereum Sepolia

The standardized H10/W4 LMS authorization changed the protected counter from 0 to 42 on chain ID 11155111. [Successful action](https://sepolia.etherscan.io/tx/0xea8e2881e026bc6721df0add54ffba4723273d7097c337f0f38a717d2a9cdde5): block 12,283,235, **472,002 total gas**. The same public signature was then deliberately replayed: [mined reverted receipt](https://sepolia.etherscan.io/tx/0x4b72ca87f98f444d5ac4befb3bfd612a0f51ee35fa5e6241bc7359c36a3ecfbf), **197,528 gas**, account nonce unchanged. Modified-instruction refusals are separately reproduced through historical `eth_call` simulations, not mislabeled as mined failures.

The independent examiner passes **48 checks with zero mismatches**, including raw digest/signature verification, canonical receipts, historical key/nonce/target state, derived refusals, the actual replay receipt, and source/settings/runtime comparisons. It trusts the RPC and local compiler; it is not a consensus client or professional audit.

| Component | Address | Actual deployment gas |
| --- | --- | ---: |
| LMS ERC-7913 verifier | `0xbc85baed7912ecabc44eb8c2ec1b66a61b1a4ac4` | 3,961,492 |
| Reference account | `0xe5fd877b8004e4dbb970aab4eea04d7df0365470` | 7,550,564 |
| Protected counter | `0x92005bb6a758fe95a3bce6aa80336bc3139b9515` | 717,874 |

The compiler targets Cancun bytecode, while the actual Sepolia runtime uses newer gas rules. [Ethereum Foundation reports Glamsterdam active on Sepolia since October 6, 2026](https://blog.ethereum.org/2026/12/01/glamsterdam-hoodi-reschedule). This explains why local Cancun deployment figures are not current Sepolia costs. No equivalent-fork competitor speedup is inferred from these different environments.

Raw evidence: `evidence/sepolia.json`, `evidence/sepolia-replay.json`, `evidence/sepolia-examined.json`. Private signing material is excluded. The resumed run measured about 265 ms public-key loading/tree preparation and 179 ms CLI signing; it did not measure fresh entropy generation in that successful resumed attempt. Signature: 2,508 bytes; key: 56 bytes; action calldata: 2,852 bytes. Exact measurements and source commit/dirty state are preserved in the JSON.

```sh
python3 examiner/live.py evidence/sepolia.json --env-file .env --require-sepolia --check-runtime --out evidence/sepolia-examined.json
# If the local Python install lacks trusted CA configuration:
python3 examiner/live.py evidence/sepolia.json --env-file .env --ca-file /etc/ssl/cert.pem --require-sepolia --check-runtime --out evidence/sepolia-examined.json
```

## Demonstrated locally

The Go development signer generated a fresh H10/W4 LMS key and signed the exact SDK/contract EIP-712 authorization digest. A separate public Anvil relayer deployed the standalone verifier, account and protected counter and submitted a zero-ETH instruction. The protected state changed from 0 to 42. The separate Python examiner reproduced the digest and signature verification, checked the transaction/receipt/historical nonce and key state, and independently derived replay and modified-instruction refusals: 22 checks, zero mismatches. Those refusals are historical `eth_call` simulations, not mined failed Sepolia transactions.

Public artifacts: `evidence/local.json`, `evidence/local-examined.json`. These are **local chain ID 31337 results**, not Sepolia receipts. The chain is disposable; use `make reproduce` to regenerate new evidence, rather than trying to resolve a local hash on a public explorer. Key randomness, deployment addresses, timestamps, signature coefficients and gas may differ on each run.

Observed initial H10/W4 action: 301,204 total transaction gas; 2,508-byte signature; 56-byte public key; 2,852-byte account execution calldata with 41,660 EIP-2028 calldata gas. Key generation was about 371 ms and CLI signing about 551 ms on this machine; these timings include process startup/tree preparation and are not a representative hardware survey. Fresh runs replace these sample values in the JSON.

Initial local deployment receipts: verifier 575,866 gas / 2,429 runtime bytes; account 1,126,682 gas / 4,382 bytes; counter 125,626 gas / 329 bytes. Measurements use Solidity 0.8.28, Cancun, optimizer 10,000 runs, no metadata hash. Compiler output size alone does not prove deployed source equivalence.

## Cryptographic and authorization checks

`forge test` passes 38 tests across the RFC vectors, differential corpus, HSS adapter, parser/mutation fuzz properties, account authorization and gas suite. Six fuzz properties run 512 cases each with a pinned seed. Official Appendix F gives two complete HSS examples and four extracted LMS levels. The lms-go corpus contributes 371 differential cases (21 valid), a separate H20 corpus and 32 samples in each measured parameter set. These fixture verdicts originated in Bedrock; the fresh independent Python check is separate evidence.

`python3 examiner/check.py --out examiner/results.json`: 1,087 independent checks, zero mismatches. Four source corpora are SHA-256 pinned and the checker refuses missing or substituted input. `python3 examiner/mutations.py`: 7/7 deliberately broken mathematical rules detected. `python3 scripts/mutations.py`: 4/4 Solidity defects detected by existing acceptance tests. The latter mutates the actual implementation in temporary copies and requires named test failures; compiler/tool failures do not count as detection.

The account suite rejects wrong signer, wrong account, wrong chain, changed target, calldata, value, recipient or deadline, expired and replayed instructions, direct verifier substitution, nested execution, and failed downstream calls. Rotation-away-and-back cannot revive a future-nonce instruction because each signature binds signerEpoch. The reference account intentionally cannot detect unsafe offchain LMS leaf reuse.

The SDK typechecks including its deployment script and tests, and its canonical digest matches Solidity in the complete local action. The dependency lock contains patched viem/tsx versions; the installation audit reported zero known npm vulnerabilities after updating them. This is dependency metadata, not a security audit of the project.

## Measured verification costs

`test/LMSGas.t.sol` measures the ERC-7913 adapter execution in a separate call frame over 32 signatures per set. The measurement includes call/encoding overhead and excludes intrinsic transaction and outer calldata costs. First-call address access differs from subsequent warm calls; do not treat this as exact cold transaction gas.

| LMS / LMOTS | Signature bytes | Min / mean / max execution gas |
| --- | ---: | ---: |
| H5 / W4 | 2,348 | 151,006 / 170,618 / 197,041 |
| H10 / W2 | 4,620 | 101,153 / 108,194 / 114,555 |
| H10 / W4 | 2,508 | 157,283 / 175,858 / 199,143 |
| H10 / W8 | 1,452 | 1,088,472 / 1,273,019 / 1,586,517 |
| H15 / W4 | 2,668 | 159,405 / 177,699 / 192,895 |

Raw output: `evidence/lms-gas.json`. Smaller signatures can require considerably more verification work. Philogy's published Safe flow has different cryptography, operation scope and EVM settings; no speedup claim or equivalent head-to-head benchmark is established. The mined Sepolia replay measures one failure path; other failure classes and equivalent full-account/rotation competitor costs remain to measure. The two Sepolia application totals cover different operations, so subtracting them is not an isolated Zama overhead measurement.

## Gate status

| Phase | State |
| --- | --- |
| 1 Discovery | Bedrock source located and attributed; roadmap and standards checked; competitor research recorded in DISCOVERY.md |
| 2 LMS/HSS core | Local acceptance suite passes; broader H25 and full HSS combination coverage remain limitations |
| 3 Ethereum account | Local authorization, rejection and migration tests pass; full local signed-action receipt independently examined |
| 4 Signer/tooling | Passed: durable signer, 16 top-level Go race tests, 4 independent RFC signatures and 2 re-derived keys, typed SDK and CLI |
| 5 Sepolia proof | Passed: real protected action, mined replay refusal, 48 independent receipt/state/runtime checks |
| 6 Zama example | Passed: isolated live encrypted update, viewer decryption, relayer denial, 100 public examiner checks; active apps unchanged |
| 7 Independent review/benchmarks | Separate core/FHE reviews and a fresh fair bare-verification baseline pass; professional audit, broader analysis and equivalent full-account comparisons remain outstanding |
| 8 Developer publication | Documentation, public-update draft and one-command local reproduction pass; public posting remains unapproved and unpublished |

The strongest December 7 update remains a real Sepolia authorized state change with reproducible refusals. That central milestone is now demonstrated here. The Zama and additional algorithm results must retain their separately documented tested/pending status.

## Live proof procedure

Configure `SEPOLIA_RPC_URL` and `SEPOLIA_PRIVATE_KEY` locally for a dedicated testnet relayer. No private value belongs in a commit, screenshot or chat. The demo uses zero-ETH protected actions and a cumulative maximum fee budget of 0.02 testnet ETH; it refuses unexpected chain IDs or excessive estimates. Inspect the configured relayer and source before running:

```sh
npm run prepare:sepolia
npm run demo:sepolia
python3 examiner/live.py evidence/sepolia.json --require-sepolia --out evidence/sepolia-examined.json
```

An actual passing run must record deployed addresses, source commit and dirty state, settings, signed public instruction, transaction hashes, gas and expected state. The independent examiner must pass against real historical RPC data. It trusts that RPC and does not prove consensus, unseen signing-state behavior or FHE confidentiality.

## Live Zama proof and independent scope

The same account authorized the [encrypted counter update](https://sepolia.etherscan.io/tx/0x1f23c7222c72dbe373b05bf066a08ebb133a15bc96807042a93a70b25378b71d), using 973,061 gas. The counter deployment used 4,332,352 gas. The operator's authorized viewer decrypted 7, and the relayer's SDK request was refused with an explicit ACL denial. Public examination passes 100 checks, including disabled global public decryption. The examiner proves public observations and code bindings, while the private decryption result remains an operator observation. It does not prove KMS/coprocessor cryptography, host consensus or professional audit.

Raw results: `evidence/zama-sepolia.json`, `evidence/zama-sepolia-examined.json`, `evidence/zama-examiner-controls.json`. Full instructions and precise limits are in ZAMA.md; independent review is in FHE_REVIEW.md. The benchmark comparison is now freshly measured in BENCHMARKS.md: Philogy uses less bare verification execution gas, LMS uses less signature calldata. No full-account speedup claim is made.

## Reproduction and genuine key rotation

The complete `make reproduce` command passed. Its disposable Cancun chain ran the main state change (35 examiner checks), installed a fresh H10/W4 signing key (22 examiner checks), and accepted a new state change from that replacement key (32 examiner checks), with zero mismatches. The driver stops its own chain afterward. The local key-rotation transaction used **265,940 gas**; this is a local Cancun measurement, not a current Sepolia quote. A fresh replacement key took about 1.22 seconds including CLI startup/tree construction on this run.

Raw rotation evidence: `evidence/local-rotation.json`, `evidence/local-rotation-examined.json`, `evidence/local-after-rotation.json` and `evidence/local-after-rotation-examined.json`. Fresh random keys change signature coefficients, costs and transaction hashes. The initial local sample discussed above is historical; `make reproduce` replaces the current local JSON with newly observed results. Main test counts remain 38 Solidity tests, 16 top-level signer race tests, two SDK tests and 1,087 independent cryptographic checks.
