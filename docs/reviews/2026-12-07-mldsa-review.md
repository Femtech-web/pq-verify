# Independent ML-DSA integration review

Date: December 7, 2026. A separate AI reviewer inspected this integration without
implementing its adapter, registration validator, migration driver or examiner.
The reviewer previously implemented the separate LMS/HSS coverage work. This is
a finite engineering review, not a professional cryptographic audit, formal
verification, production approval or independent hardware-custody assessment.

## Scope and security model

Reviewed `contracts/adapters/ERC7913MLDSA44Verifier.sol`,
`algorithms/mldsa44/{registration.py,UPSTREAM.json}`, the vendored preparation and
core/helper boundaries, `scripts/{mldsa-key.py,mldsa-vectors.py,mldsa-demo.ts,mldsa.py,fetch-mldsa-vectors.py}`,
`examiner/mldsa.py`, and `algorithms/mldsa44/test/Integration.t.sol`. A small
additional review covered the source-bound static-analysis gate and triage.
The reviewer made no implementation changes, accessed no live private keys,
sent no transactions and contacted nobody. The review's own cryptographic
checks used only public test data, local pinned reference libraries and local
source files. The only file written for this review is this report.

The supported model is a **trusted-client, retained-KeyGen-seed-bound per-key
registration**, Pure ML-DSA-44 with empty context. It is not a permissionless raw
public-key registration mechanism. The account owner must approve the actual
adapter/core/helper deployment and register only a complete prepared blob
validated against the intended raw key and retained private seed. The onchain
constructor pins approved bytes; it cannot establish that private derivation.

## Findings and dispositions

| ID | Finding | Review-time disposition |
| --- | --- | --- |
| MR-R1 | Initial `mldsa-key.py` called `pathlib.Path.open(..., opener=...)`. `Path.open` does not accept `opener`, so first provisioning raises `TypeError`. | **Fixed.** The implementer changed it to built-in `open(keyfile, 'x', opener=...)`, preserving exclusive creation and mode 0600. Corrected source inspected. The subsequent producer's ten-outcome local proof now provisions and signs successfully; its saved public examiner report has 119 passing checks. |
| MR-R2 | Initial public examiner independently fixed state totals and success/revert rows, but did not fully fix each negative instruction's original key/verifier/epoch/nonce/target/data. It checked a wrong-key signature was invalid under the intended key without checking that it was genuinely valid under the separately generated wrong key. The old-future row did not independently require the original LMS epoch and matching future nonce. | **Fixed assurance gap.** Inspected the new fixed ten-row original-authority/instruction model, positive other-key verification, positive original-number-7 verification for the modified action, and explicit nonce 4/old epoch 1/LMS identity binding. All corresponding saved checks pass. The reviewer separately recomputed all ten signature verdicts and both positive negative-class checks from public JSON. No adapter/account bypass was identified from the original gap. |
| MR-R3 | The first static-analysis review snapshot covered the eight original production Solidity files, excluding the new ML-DSA adapter. Its report also referred to a separate isolated ML-DSA scan before such a report existed. | **Fixed scope/evidence gap.** Current root scan source-binds all nine production files including the adapter: 13 reviewed findings, zero unknown/stale, real unsafe-transfer control detected and gated. The isolated six-file arithmetic scan records 21 reviewed informational findings, zero unknown/stale. Both current source-hash maps independently checked by the reviewer. Raw helper bytecode remains explicitly outside Slither's source scan. |
| MR-R4 | Provisioning fsynced the key file and new key directory, but not the parent's newly created directory entry. | **Fixed program ordering/precondition.** Provisioning now requires a pre-existing durable parent and fsyncs that parent after creating the new directory; it then fsyncs the key file and child directory before public output. The demo additionally syncs work, `.secrets` and project directory entries. Source inspected. Storage/ancestor durability and trustworthy local permissions remain operator assumptions; no hardware power-loss guarantee follows. |
| MR-R5 | The pinned Keccak helper's 19,617-byte permutation core has no preserved source generator. The batch wrapper rebuilds from those pinned bytes, but cannot regenerate that missing input from higher-level source. | Explicit residual provenance/assurance limit in `UPSTREAM.json` and helper documentation. Code-hash binding prevents substitution; finite known-answer/differential tests do not repair missing provenance or establish a professional audit. Do not claim a completely source-reproducible cryptographic backend. |

This table preserves the original issues and inspected follow-up dispositions.
The missing helper-core generator remains an open assurance boundary. No further
material integration defect was identified by this finite review under the
stated mandatory trusted-client registration and approved-runtime assumptions.

## Independently checked public mathematics and vectors

The reviewer ran read-only checks against the actual local files using
`dilithium-py==1.5.1` and `pqcrypto==0.4.0` (PQClean C verification):

- All **14 vendored file SHA-256 pins** in `UPSTREAM.json` match.
- All **25 official selected key-generation seeds** derive the exact public key
  recorded in the pinned public NIST input subset.
- **47 signature cases** (34 selected official-interface cases and 13 locally
  derived controls) produce the stated verdict in both independent reference
  paths. Every one of their complete prepared blobs matches the separately
  packaged polynomial expansion/packing.
- An exhaustive **1,024-value single-coefficient sweep** confirms that the
  Solidity interval `12 <= coefficient <= 1011` exactly matches the Python
  centered-lift predicate `abs(8192 * coefficient mod± q) > (q-1)/88`.
- A genuine public fixture's seed/key/blob registration passes. The correct-size
  zero-matrix/t1 forged blob fails exact registration. Its forged signature also
  fails the independent raw-key C verifier.

These are the reviewer's own read-only calculations, separate from the
implementer's Solidity and local-chain gates. The checks did not write vector
reports or regenerate fixtures. They do not rerun every upstream test, proof,
Wycheproof input or official NIST population. In particular, a count of locally
derived cases must not be advertised as a count of official NIST answers.

The primary standard is [NIST FIPS 204](https://csrc.nist.gov/pubs/fips/204/final).
The fetched public inputs are pinned to the NIST ACVP repository revision
`c719d09ba78c58c8a2083f0967c23fafb2e088bc`; the extractor retains source URLs and
full-input hashes, selects ML-DSA-44 external-interface cases, and distinguishes
official verdicts in their own domain from this empty-context Pure interface.
At that restricted interface the selected official set has six must-accept
answers. Valid signatures from another context or prehash mode are supposed to
be refused here. This is a constrained implementation profile, not FIPS module
validation or proof of complete standards conformance across all interfaces.

## Registration and key-binding assessment

`validate_registration` first requires the retained 32-byte seed to derive the
exact 1,312-byte raw public key. It then requires the entire 20,545-byte blob to
match both preparation paths. The blob consists of the leading STOP byte,
64-byte `tr = SHAKE256(pk)`, four transformed lifted t1 polynomials, and sixteen
matrix polynomials. The packing reverses coefficient order inside each
big-endian 32-byte word so that coefficient lane zero occupies the least
significant bits. Every stored four-byte coefficient must be strictly below
8,380,417. The extra centered-lift floor rejects known degenerate ends of the
t1 coefficient range; it is explicitly a floor, not a proof of genuine key
generation or a replacement for the retained-seed check.

The per-key adapter pins the exact raw-key Keccak hash, prepared address/hash,
core address/hash and expected structural lengths. Each verification rechecks
the content pins, raw key and exact signature size before calling the core with
the exact 32-byte message. The upstream core independently checks its fixed
Keccak-helper content at construction and every verification. A substituted
blob, core or helper therefore cannot silently inherit the previous approved
configuration. Constructor short-circuiting also prevents the t1 floor from
reading a wrong-length key.

This does **not** make the constructor a registrar. A current owner can bypass
the trusted client, supply a bad complete-size prepared blob, pin its hash and
deploy an adapter that accepts a public forgery even while naming a genuine raw
key. The explicit Solidity unsafe-setup control is appropriate evidence of this
residual boundary. Neither code hash, canonical coefficients, t1 floor, a
signature challenge, nor a proof of possession substitutes for the complete
trusted registration workflow. No recovery backdoor or onchain global approval
registry is implemented.

## Secret-handling and migration assessment

The provisioning path obtains a fresh seed with `os.urandom`, stores it in a
private local file and emits only the public key, prepared public blob and
validation flags. Signing reads that seed locally, derives the signing key and
checks its public identity before producing a signature verified by both Python
and C references. The inspected process arguments contain only a directory and
public digest; the seed is not passed to RPC, constructor arguments, output
manifests or ordinary stdout. Published deterministic seeds in the vector
builder are deliberately test data, separate from the fresh private demo keys.

The Python implementation is educational, exportable software custody. These
checks do not establish constant-time execution, protected memory, entropy
quality under a compromised host, secure backup or hardware protection. ML-DSA
is stateless, so copying a seed does not create the LMS one-time-index hazard;
it still copies signing authority and can compromise custody.

The local producer starts with an LMS-authorized action, obtains an ML-DSA
destination acceptance proof under the separate EIP-712 acceptance domain,
then uses the current LMS key to authorize the exact ML-DSA verifier/key
installation. It challenges the queued LMS instruction, genuinely wrong ML-DSA
key, changed action and replay; the ML-DSA key authorizes the return to LMS. The
old LMS future instruction remains bound to the old epoch, while a newly signed
LMS action at the restored key's new epoch can succeed. This is the correct
semantic distinction: old instructions cannot revive, but an owner may
deliberately reinstall an earlier key and sign new instructions.

The examiner independently rederives public prepared-key math, exact code and
immutable bindings, scoped digests, signature validity, historical state,
receipts, exact refusal selectors and both acceptance domains. Private seed
generation/binding remains producer-side trusted-host evidence, which public
examination cannot establish. MR-R2's original negative-scenario gap is now
closed by the inspected fixed model and positive alternate-domain checks.

The model necessarily reads the newly generated keys/addresses from public
evidence; that does not make them unbound producer expectations. Initial LMS
authority is checked against the source-bound account state before its accepted
action. The ML-DSA key is independently expanded into the exact deployed blob,
and the adapter runtime/getters bind its raw-key hash, blob, core and content
hashes. The fixed migration calldata installs that same reviewed adapter/key,
and historical account getters bind each phase to the actual installed pair.
Substituting an unused reviewed deployment in metadata fails these bindings.
What these public checks cannot establish is private seed generation or owner
intent outside the exact approved instruction; neither is advertised as a
publicly proved property.

## Follow-up evidence inspected

The implementer reports seven passing ML-DSA Solidity acceptance tests, including
the 34 selected official and 13 derived cases, strict norm/hint boundaries,
key/blob/core/helper bindings, degeneracy floors and the deliberately unsafe
registration forgery. The actual local migration proof records ten mined
outcomes; `evidence/mldsa-local-examined.json` has **119 checks, zero mismatches**.
The reviewer inspected that complete passing report, verified the producer's
source hashes still match, and separately recomputed ten scoped signature
verdicts plus the genuine-other-key and genuine-original-number-7 checks from
the public record. The reviewer did not independently rerun those EVM
transactions or access their private seeds; producer-run EVM evidence and the
reviewer's read-only calculations remain distinct.

## Static-analysis gate assessment

The inspected gate pins Slither/compilation tool versions, refuses changed
production source hashes, preserves reviewed findings, rejects unknown IDs or
changed detector/severity, rejects stale reviewed IDs, and includes a real
unprotected-transfer control in temporary Solidity code. `--fail-none` only
prevents scanner exit policy from deciding the result; the explicit source-bound
review gate still rejects unreviewed findings. It does not silently suppress the
reported account execution/reentrancy/assembly findings. The existing rationales
match the account's signed call, executing guard, nonce-before-call and rollback
behavior, and the LMS Yul shift operand convention.

That reasoning does not scan a newly added source by itself. The updated root
and isolated-core scan/triage reports now close MR-R3 for the inspected source
snapshot. All findings remain visible, including root high-severity policy/guard
findings and the isolated core's assembly/dead-code/complexity notices. Static
analysis does not prove the FIPS arithmetic, digest domains, registration
semantics, raw helper behavior or secret custody.
