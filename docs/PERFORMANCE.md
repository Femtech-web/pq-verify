# Performance

All local numbers use Solidity 0.8.28, EVM `cancun`, optimizer 10,000 runs, no
via-IR, no metadata hash, Foundry/Anvil 1.4.4, measured 2026-12-06/07. They are
samples from specific inputs, not worst-case bounds, and local Cancun gas differs
from current Sepolia or mainnet pricing.

## Verification gas

Execution gas of one ERC-7913 `verify` call in its own frame, over 32 real
signatures per parameter set (`test/LMSGas.t.sol`, `evidence/lms-gas.json`).
Excludes transaction overhead and calldata.

| LMS / LM-OTS | Signature bytes | Min / mean / max gas |
| --- | ---: | ---: |
| H5 / W4 | 2,348 | 151,006 / 170,618 / 197,041 |
| H10 / W2 | 4,620 | 101,153 / 108,194 / 114,555 |
| **H10 / W4** | **2,508** | **157,283 / 175,858 / 199,143** |
| H10 / W8 | 1,452 | 1,088,472 / 1,273,019 / 1,586,517 |
| H15 / W4 | 2,668 | 159,405 / 177,699 / 192,895 |

Cost depends mostly on the Winternitz width and the signed digest; tree height
adds one hash per level. H20 and H25 were not gas-sampled.

## Rejection cost

Rejecting a bad signature can cost as much as accepting a good one
(`test/OperationalGas.t.sol`, `evidence/performance-lms-failures.json`, one
controlled case per row):

| LMS / LM-OTS | Valid | Malformed header | Wrong last path byte | Searched expensive invalid |
| --- | ---: | ---: | ---: | ---: |
| H10 / W4 | 186,558 | 2,939 | 186,579 | 207,504 |
| H10 / W8 | 1,301,897 | 2,950 | 1,301,918 | 1,657,643 |

The "searched" column is the costliest of 4,096 canonical-looking invalid
signatures found without any key; it is not a proven upper bound. For HSS, a bad
final level is found only after the earlier levels are verified: the RFC case 1
signature costs 2,388,781 gas valid and 2,388,792 with its final path corrupted.
Set a gas budget on verification calls; a call that runs out of gas returns no
data and must be treated as invalid (`test_boundedCallerFailsClosedWhenVerificationRunsOutOfGas`).

## Full account actions

| Operation | Gas | Context |
| --- | ---: | --- |
| `PQAccount.execute`, H10/W4, counter 0 → 42 | 472,002 | Sepolia receipt, 2026-12-06, 2,852 bytes calldata |
| Replay of that instruction (reverted) | 197,528 | Sepolia receipt |
| `PQAccount.execute` with the Zama FHE counter | 973,061 | Sepolia receipt, includes FHE work |
| Protected write, H5/W4 test key | 243,858 | Local execution bracket |
| Signer and verifier rotation, H5/W4 | 231,938 | Local execution bracket |
| Replay rejected before verification | 6,062 | Local execution bracket |

Deployment on Sepolia cost 3,961,492 (verifier), 7,550,564 (account) and 717,874
(counter) gas on 2026-12-06, several times the local Cancun figures (575,866,
1,126,682 and 125,626). Sepolia's gas schedule at that date differed from the local
Cancun configuration, so local deployment numbers do not predict live costs.

## Memory

Peak EVM memory of the verifier's own frame, measured from streamed traces of
real transactions on a local chain ([MEMORY.md](MEMORY.md)):

| Case | Peak |
| --- | ---: |
| LMS H10/W4, valid or late-invalid | 2,432 bytes |
| LMS H10/W2, valid | 4,544 bytes |
| LMS H10/W8, valid | 1,376 bytes |
| HSS 2 levels (RFC case 2), valid | 2,656 bytes |
| ML-DSA-44 core root frame, valid or late-invalid (experimental) | 33,440 bytes |

These are sampled inputs. H15–H25, deeper HSS, account frames and the ML-DSA
helper's own frames were not measured.

## Signer timing

On the development machine, building the H10 tree and signing took a few hundred
milliseconds per CLI call (178 ms signing in the Sepolia run, including process
start). The signer rebuilds the tree on every call; that is why it is limited to
H10. This is not a hardware benchmark.

## Fitting into transactions

- ERC-4337 bundlers apply validation gas and size limits (ERC-7562). Large LMS
  signatures and verification gas in the hundreds of thousands may not fit; this
  has not been tested.
- Check the network's per-transaction gas cap and calldata pricing before
  choosing W8 or multi-level HSS.

Comparison with Philogy's Lamport verifier: [BENCHMARKS.md](BENCHMARKS.md).
