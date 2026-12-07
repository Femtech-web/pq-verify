# ML-DSA-44 research integration

> **Research only.** Not part of the npm package, not audited, not a general
> ML-DSA verifier. Safe only with the trusted, seed-bound registration described
> below. Do not deploy it for real value.

Status on 2026-12-07: **implemented and tested locally**, including genuine LMS →
ML-DSA-44 → LMS account migration. The supported profile is Pure ML-DSA-44,
empty context, signing the exact 32-byte ERC-7913 digest. Other ML-DSA parameter
sets, prehash modes, nonempty contexts and SLH-DSA are not implemented. No ML-DSA
Sepolia transaction or professional audit is claimed.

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

Zama's roadmap names ML-DSA/ML-KEM without selecting the precise attestation
signature scheme. This 44/Pure/empty-context profile is an engineering choice,
not Zama endorsement. ML-KEM is key establishment, outside signature verification.

## Where it fits in the repository

- `contracts/experimental/ERC7913MLDSA44Verifier.sol`: the per-key ERC-7913 adapter.
- `algorithms/mldsa44/`: the pinned Fireblocks core, helper bytecode, preparation
  code, registration validator and tests, built as a separate via-IR Foundry project.
- `scripts/mldsa/mldsa-key.py`, `scripts/mldsa/mldsa-demo.ts`, `scripts/mldsa/mldsa-vectors.py`,
  `examiner/mldsa.py`: key provisioning, the local migration run, vectors and the
  public examiner.

Earlier package archives shipped this tooling inside the npm tarball
(`evidence/mldsa-package.json`). The 0.1.0 package does not; use the repository.
