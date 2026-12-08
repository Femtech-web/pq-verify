# ML-DSA-44 research integration

> **Research only.** Not part of the npm package, not audited, not a general
> ML-DSA verifier. Safe only with the trusted, seed-bound registration described
> below. Do not deploy it for real value.

Status on 2026-12-08: **tested locally and run on Ethereum Sepolia.** Locally, an
account migrates LMS → ML-DSA-44 → LMS. On Sepolia, one account moved LMS →
ML-DSA-44 → composite ECDSA + ML-DSA-44 with mined refusals at every stage
(`evidence/mldsa-sepolia.json`, 103 independent checks, 0 mismatches). The supported
profile is Pure ML-DSA-44, empty context, signing the exact 32-byte ERC-7913 digest.
Other ML-DSA parameter sets, prehash modes, nonempty contexts and SLH-DSA are not
implemented. No professional audit is claimed.

## On Sepolia, and the composite verifier

| Step | Gas |
| --- | ---: |
| Deploy Keccak helper (21,622 bytes) | 33,632,276 |
| Deploy prepared public key (20,545 bytes) | 31,917,857 |
| Deploy ML-DSA-44 core (23,978 bytes) | 37,213,617 |
| Deploy the per-key adapter / composite verifier | 3,176,824 / 2,860,565 |
| LMS signs the rotation to a 1,312-byte ML-DSA-44 key | 4,650,833 |
| One ML-DSA-44 action | 1,430,800 |
| One composite ECDSA + ML-DSA-44 action | 1,443,306 |

Sepolia now prices new state far higher than Cancun, so code deposits and new storage
dominate: the three large deployments each exceeded the 16,777,216 per-transaction gas
cap and were accepted. Verification itself is ordinary computation: an ML-DSA-44 action
costs about three times an LMS one.

`ERC7913CompositeVerifier` takes a 1,332-byte key (ECDSA signer address followed by the
ML-DSA-44 key) and a 2,485-byte signature (65-byte ECDSA signature followed by the
ML-DSA-44 signature over the same digest). It checks ECDSA first, rejects malleable
high-`s` signatures, then asks the registered ML-DSA-44 adapter. Both must pass, so the
key stays safe while either scheme holds. This is the shape of the composite
(classical + post-quantum) signatures in Zama's
[post-quantum roadmap](https://www.zama.org/post/zama-post-quantum-roadmap); it is an
independent experiment, not Zama's design.

An immutable per-key adapter, mandatory seed-bound local
registration validation, pinned upstream core/helper, official vectors and a
real local migration proof with a separate public examiner.

A correctly sized blob can accept a public forgery. The EVM
negative control demonstrates that fact; the registration validator rejects the
same blob before deployment. Proof of possession alone is insufficient.

The existing account, EIP-712 scope, nonce and epoch are
unchanged. LMS keeps its original compiler settings; ML-DSA arithmetic is isolated
under `algorithms/mldsa44` with via IR. Its six sources are byte-identical to the
pinned MIT upstream revision, with licenses/file hashes preserved.

## Mandatory registration boundary

This is the **trusted-client registration** shape, not permissionless onchain
public-key derivation. The development client retains a private 32-byte KeyGen
seed and rederives its exact 1,312-byte public key. It compares the entire
20,545-byte prepared blob using pinned Fireblocks public math and the separately
installed `dilithium-py` polynomial implementation. It checks canonical
coefficients, exact key/blob sizes, fixed 64-byte `tr`, and the leading `0x00`.

Both client and adapter reject the documented degeneracy floor: at least half
of `t1`'s coefficients must have centered lifted magnitude above `gamma2`.
This refusal floor is **not** a certificate of honest generation; private seed
binding remains mandatory. Bare public-key imports without that retained seed
are deliberately unsupported by the normal CLI.

The new adapter pins the raw-key hash, core/blob addresses and both exact runtime
hashes. The core pins helper code at deployment and each call. The deployment
client matches actual code to local artifacts and independent prepared bytes;
rotation additionally requires owner-approved verifier policy, separate new-key
acceptance and old-key authorization.

**The constructor cannot prove seed binding or expansion.** An owner bypassing
the validator can pin an unsafe blob. A passing negative control demonstrates
that unsafe raw-constructor setup accepting a public forgery. Size/hash only bind
bytes, not derivation. Never trust a relayer-selected adapter. A generic raw-key
verifier would require onchain expansion or a sound proof; neither is claimed.

Private seeds remain in exclusive mode-0600 files in ignored directories; never
in stdout, constructor data, RPC or evidence. Provisioning requires an existing
durable restricted parent and fsyncs parent, key file and child directory. The
Python signer is educational, not constant-time or production custody.

## Current acceptance evidence

- **25 official NIST KeyGen answers**, exact public-key derivation from published
  public test seeds.
- **34 official signature cases**, including six actual official must-accept
  answers at the empty-context Pure interface and invalid/context/prehash refusals.
- **13 derived cases** for exact digest, wrong key/message, lengths, commitment,
  hints, norm boundaries, context and prehash confusion. All 47 verdicts agree
  across `dilithium-py==1.5.1`, independent PQClean C (`pqcrypto==0.4.0`) and EVM.
- **Seven Solidity tests** also challenge exact key/code binding, helper/core/blob
  substitutions, strict norm limits, registration structure, degeneracy and the
  unsafe-blob control. Whole-test gas includes large JSON and many deployments;
  it is not single-verification gas.
- **Ten local mined outcomes** cover genuine cross-family migration, new-key
  control, genuine wrong-key/modified actions, replay and old-authority rejection.
  The public examiner passes **119 checks, zero mismatches**, including complete
  independently derived prepared bytes, exact runtime/immutable bindings, fixed
  original negative instructions, canonical receipts/state and both key proofs.
  Private seed generation/binding remains a producer-side trusted-host observation.

Official sources are pinned to
[NIST ACVP revision c719d09](https://github.com/usnistgov/ACVP-Server/tree/c719d09ba78c58c8a2083f0967c23fafb2e088bc/gen-val/json-files)
and four checked SHA-256 values. Floating pins from the earlier assessment
differed and were refused; the authoritative fixed revision was inspected and
deliberately pinned. Local re-signings are not labelled NIST signature answers.

Actual local Cancun transaction and deployment gas is recorded per receipt in
`evidence/mldsa-local.json`. The protected ML-DSA action is approximately 1.4
million total gas in the sampled runs. These are individual local receipts,
not Sepolia prices, means or throughput guarantees. Fresh keys change costs.

```sh
make setup-mldsa
make verify-mldsa
# Optional authoritative input re-fetch, with exact pins checked:
python3 scripts/mldsa/fetch-mldsa-vectors.py
```

Code: `contracts/experimental/ERC7913MLDSA44Verifier.sol`,
`algorithms/mldsa44/registration.py`, `scripts/mldsa/mldsa-key.py`,
`scripts/mldsa/mldsa-vectors.py`, `scripts/mldsa/mldsa-demo.ts`, `examiner/mldsa.py`,
`algorithms/mldsa44/test/Integration.t.sol`. Public results are
`evidence/mldsa-{vectors,local,local-examined,static-analysis,memory,memory-examined}.json`.
Review findings and fixes are preserved in [reviews/2026-12-07-mldsa-review.md](reviews/2026-12-07-mldsa-review.md).

## Remaining assurance and provenance limits

The upstream 21,622-byte Keccak helper is hash-bound and its batch wrapper
rebuilds exactly from the pinned core. **The core's original generator was not
preserved upstream.** Behavioral vectors and code pins do not repair that source
provenance gap. No full upstream proof/test campaign is claimed as rerun here.
Registration still trusts the host, dependencies and owner deployment choices;
the examiner does not publicly prove private entropy or seed possession. No
professional audit, hardened custody or production-funds approval follows.

Zama's roadmap (3 December 2026) names ML-KEM and ML-DSA as the NIST lattice standards
related to its LWE/GLWE foundations, moves coprocessor attestations to post-quantum
signatures and user-decryption responses to composite schemes in Q1 2027, and leaves
onchain verification to each host chain. It does not name a parameter set. This
44/Pure/empty-context profile is an engineering choice, not Zama endorsement. ML-KEM is
key establishment, outside signature verification.

## Where it fits in the repository

- `contracts/experimental/ERC7913MLDSA44Verifier.sol`: the per-key ERC-7913 adapter.
- `contracts/experimental/ERC7913CompositeVerifier.sol`: ECDSA + ML-DSA-44, both required;
  tests in `algorithms/mldsa44/test/Composite.t.sol`.
- `scripts/mldsa/mldsa-sepolia.ts`, `examiner/mldsa_sepolia.py`: the Sepolia run and its
  independent examiner.
- `algorithms/mldsa44/`: the pinned Fireblocks core, helper bytecode, preparation
  code, registration validator and tests, built as a separate via-IR Foundry project.
- `scripts/mldsa/mldsa-key.py`, `scripts/mldsa/mldsa-demo.ts`, `scripts/mldsa/mldsa-vectors.py`,
  `examiner/mldsa.py`: key provisioning, the local migration run, vectors and the
  public examiner.

Earlier package archives shipped this tooling inside the npm tarball
(`evidence/mldsa-package.json`). The 0.1.0 package does not; use the repository.
