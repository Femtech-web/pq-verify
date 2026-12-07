# Experimental ML-DSA-44 integration

December 7 update: **implemented and tested locally**, including genuine LMS →
ML-DSA-44 → LMS account migration. The supported profile is Pure ML-DSA-44,
empty context, signing the exact 32-byte ERC-7913 digest. Other ML-DSA parameter
sets, prehash modes, nonempty contexts and SLH-DSA are not implemented. No ML-DSA
Sepolia transaction or professional audit is claimed.

**What we built:** An immutable per-key adapter, mandatory seed-bound local
registration validation, pinned upstream core/helper, official vectors and a
real local migration proof with a separate public examiner.

**Like I'm five:** We check how the new key was made and that every byte of its
prepared lock record is correct before the old key approves moving the account.

**Why it matters:** A correctly sized blob can accept a public forgery. The EVM
negative control demonstrates that fact; the registration validator rejects the
same blob before deployment. Proof of possession alone is insufficient.

**How it fits:** The existing account, EIP-712 scope, nonce and epoch are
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

Observed local Cancun total gas: protected ML-DSA action **1,419,275**;
LMS-authorized installation **1,170,667**; ML-DSA-authorized return **1,361,120**.
Helper/core/blob deployments used 4,716,360 / 5,163,377 / 4,434,609 gas; per-key
adapter deployment used 930,514. These are individual actual local receipts,
not Sepolia prices, means or throughput guarantees. Fresh keys change costs.

```sh
make setup-mldsa
make verify-mldsa
# Optional authoritative input re-fetch, with exact pins checked:
python3 scripts/fetch-mldsa-vectors.py
```

Code: `contracts/adapters/ERC7913MLDSA44Verifier.sol`,
`algorithms/mldsa44/registration.py`, `scripts/mldsa-key.py`,
`scripts/mldsa-vectors.py`, `scripts/mldsa-demo.ts`, `examiner/mldsa.py`,
`algorithms/mldsa44/test/Integration.t.sol`. Public results are
`evidence/mldsa-{vectors,local,local-examined,static-analysis}.json`.
Independent findings and fixes are preserved in MLDSA_REVIEW.md.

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

## Initial December 6 assessment, retained as history

Status on 2026-12-06: **assessed and compiled in an isolated experiment; not an implemented or tested ERC-7913 integration in this repository.** The shipped account demonstration uses LMS. No ML-DSA, ML-KEM or SLH-DSA support is claimed by that demonstration.

## What Zama actually named

Zama's [post-quantum roadmap](https://www.zama.org/post/zama-post-quantum-roadmap) names ML-KEM and ML-DSA as NIST standards in the lattice family related to TFHE's LWE/GLWE foundations. The page does not select ML-DSA as the exact coprocessor-attestation scheme. ML-KEM establishes keys; it does not sign instructions and does not belong behind a signature-verification interface. ML-DSA is the appropriate named algorithm to investigate for a second signature adapter. This is an engineering choice, not a claim that Zama requires ML-DSA-44.

## Candidate inspected

The [Fireblocks ML-DSA verifier](https://github.com/fireblocks-labs/evm-ml-dsa-verifier/tree/cca262b537a5ac2ee55efb427e5c61de0308e566) was downloaded into the ignored `.cache/fireblocks-mldsa` directory for this assessment. Exact source revision:

```text
cca262b537a5ac2ee55efb427e5c61de0308e566
```

Its [license](https://github.com/fireblocks-labs/evm-ml-dsa-verifier/blob/cca262b537a5ac2ee55efb427e5c61de0308e566/LICENSE) is MIT, Copyright 2026 Fireblocks Ltd.; its Python reference separately preserves Giacomo Pope's MIT license. No candidate source was added to this repository's production contract tree.

The implementation verifies FIPS 204 ML-DSA-44, Pure/external mode with **empty context**: it adds `0x00 || 0x00` before the message. A future ERC-7913 adapter must pass the exact 32 digest bytes as that message; it must not accidentally apply HashML-DSA or a second application digest convention. Raw public keys are 1,312 bytes; signatures are exactly 2,420 bytes. ML-DSA-65/-87 and nonempty contexts would remain unsupported by this candidate integration.

Its six source files are `MLDSA44Verifier.sol`, `IMLDSAVerifier.sol`, `FastKeccak170.sol`, `Decode.sol`, `Ntt.sol` and `InvNtt.sol`. The verifier additionally needs a deployed Keccak-f[1600] helper and one preprocessed public-key data contract per key. It is explicitly unaudited upstream research code. Upstream proof/test reports are not a professional audit of this project, and have not been rerun here.

## What was actually tried

The project's installed Solidity 0.8.28 compiler successfully compiled all six candidate source files for Cancun using via IR:

```sh
cd .cache/fireblocks-mldsa
forge build src/MLDSA44Verifier.sol --use 0.8.28 --evm-version cancun --via-ir --offline
```

Observed result: compiler successful; deployed verifier runtime **24,032 bytes**, below EIP-170's 24,576-byte limit by only 544 bytes. This is the candidate artifact under the experiment's settings, including its metadata settings, not a deployed project artifact. The upstream default uses Solidity 0.8.30, Osaka and via IR; its published gas figure cannot be copied as our measurement.

A genuine non-IR attempt with the same local compiler failed:

```sh
FOUNDRY_VIA_IR=false forge build src/MLDSA44Verifier.sol --use 0.8.28 --evm-version cancun --no-cache --offline
```

Observed result: `Stack too deep` in inline assembly. The repository's LMS compilation and benchmark settings were kept unchanged. A later integration can use Foundry's per-source compiler restrictions and additional via-IR settings profile; changing every LMS artifact's pipeline merely to compile the candidate would invalidate the existing benchmark identity.

Compilation is not cryptographic verification. No ML-DSA signature acceptance, negative test suite, account authorization or live deployment has passed in this project yet.

## The security gate that prevents a trivial adapter

The candidate takes a **prepared-key contract address**, rather than a raw public key. Its data code is 20,545 bytes: `0x00 || tr || t1hat || Ahat`. Exact size alone does not show these values were derived from a genuine key. The [upstream safety report](https://github.com/fireblocks-labs/evm-ml-dsa-verifier/blob/cca262b537a5ac2ee55efb427e5c61de0308e566/docs/SAFETY.md) explicitly states that an attacker can construct a correct-sized bogus blob that accepts forged messages. A proof of possession is not sufficient to rule out maliciously chosen degenerate keys.

Wrapping `verify(attackerSuppliedBlob, digest, signature)` and returning ERC-7913 magic would therefore create an unsupported raw-key security claim. The account must install only a prepared blob whose complete bytes were checked against the trusted preprocessing of its intended raw key. Key generation must be controlled or independently validated; never publish the private generation seed as evidence. The installed configuration must bind the blob's code content and its raw-key identity. Rotation needs the same checks as creation. An address-plus-codehash pins data, but does **not**, by itself, prove that data is a correct public-key expansion.

The Keccak helper is a different trust edge: the upstream core pins its runtime content both in its constructor and on every verification call. Preserve that check. Required helper runtime is 21,622 bytes with Keccak-256:

```text
0x4afb4435879cdf8e50474c7aab2bc3a679caed432550ad6dba64f509309a817b
```

The reusable boundary can remain ERC-7913. A future implementation should use an immutable verifier/helper and a precisely documented prepared-key encoding, with a deployment client that recomputes the data byte for byte, checks the RPC code, and feeds only that authorized configuration into `PQAccount`. It must disclose that trusted client preprocessing is part of its security boundary; a raw-key-only verifier would need to perform the derivation onchain or verify a sound proof of that derivation.

## Required acceptance work before advertising support

1. Vendor the exact source, helper artifact and preprocessing code with licenses and file hashes; verify the helper's code hash locally.
2. Define the key encoding and registration trust boundary. Independently derive a fresh development key, recompute its prepared data, reject a mismatched raw key/blob/hash, and demonstrate rejection of correct-sized forged blobs at the registration boundary.
3. Exercise independent FIPS 204 vectors and reference signatures, including invalid hints, norm boundaries, truncated/oversized signatures, wrong messages and keys, nonempty context and prehash-mode confusion. Upstream locally generated KAT-format files must not be relabeled official NIST answers.
4. Implement and test exact ERC-7913 success/failure conventions, then sign a real account digest and challenge modified/replayed actions and authorized key/verifier rotation. Add an examiner path that checks ML-DSA and raw-key preprocessing independently of the adapter.
5. Measure key preparation, all three deployments, bytecode sizes, full account gas and failures under the same actual fork as the demonstration. The [Ethereum Foundation's December 1 update](https://blog.ethereum.org/2026/12/01/glamsterdam-hoodi-reschedule) reports Sepolia's Glamsterdam activation on October 6, 2026. Its state/code pricing makes upstream Osaka public-key/helper deployment figures especially unsuitable as current Sepolia estimates. Record real receipts before claiming affordability.

The remaining work is an integration and evidence gate, rather than a missing Solidity compiler or a reason to write custom lattice mathematics. The bounded attempt established a pinned, permissively licensed, locally compilable candidate and identified its critical registration requirement. It did not establish a safe general-purpose ML-DSA adapter, so that extension remains explicitly pending.
