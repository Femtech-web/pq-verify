# Key and verifier migration

PQAccount permits rotation only through an instruction authorized by its current signer and executed as a self-call. The exact replacement address and key bytes are signed. Nonce never resets, and signerEpoch increments even when restoring an earlier key. A relayer cannot install a replacement on its own.

The contract intentionally does not maintain a global registry of approved cryptographic algorithms. A current owner can authorize an unsafe verifier or unusable key. That is a real trust boundary; a valid signature does not establish a replacement algorithm's strength. The SDK makes an owner-approved deployment policy and destination-key acceptance the normal preparation path:

```ts
import { prepareSignerRotation } from 'pq-verify/migration';
import { authorizationDigest } from 'pq-verify/authorization';
import { signDigest } from 'pq-verify/signer';

const rotation = await prepareSignerRotation(
  client, account,
  {verifier: successorVerifier, publicKey: successorKey, deadline},
  approvedImmutableVerifiers,
  digest => signDigest(binary, newKeyDirectory, digest),
);
const oldSignature = signDigest(binary, oldKeyDirectory, authorizationDigest(rotation), {rotation: true});
// Submit the returned exact account action using the old signature.
```

`approvedImmutableVerifiers` is owner-controlled configuration containing `{address, runtimeCodeHash}` for reviewed deployments. Obtain it independently of relayer requests. The helper checks that the destination code matches, asks the new key to sign a separate EIP-712 acceptance domain, verifies that proof, rechecks code and current account state, then returns the old-key authorization. It does not broadcast or access a private key. Code hashes pin bytes; they do not prove a verifier is immutable, strong, correctly audited, or free from stateful proxy behavior. Only reviewed immutable deployments belong in this policy.

The acceptance domain binds the exact rotation authorization, chain/account, old signer/epoch/nonce/deadline and destination. Its signature cannot authorize account execution. For LMS, it consumes a new-key leaf even if migration never lands. The old key also consumes a leaf when signing the actual rotation. The CLI's rotation flag only allows reserved capacity; it does not inspect policy or prove that a digest is a rotation.

Pending operations can compete with a rotation. Whichever authorized instruction consumes the current account nonce first determines the result. Never rewrite a pending instruction's nonce/epoch or automatically re-sign it after migration. Reconcile actual receipts and account state, then require a new explicit instruction where necessary. A restored key does not revive its earlier future-nonce signatures because epochs differ.

## Failure and recovery assumptions

- Retain exclusive control of the old signer until the rotation is canonically observed and the new key has demonstrated control. Choose confirmation/finality policy for the deployment; one receipt is not irreversible finality.
- A lost or exhausted sole key cannot sign its own recovery. The reference account has no administrator backdoor or independent recovery guardian. An adopter requiring that availability must preauthorize a separately reviewed recovery design before funding it.
- A compromised current key can authorize harmful rotations. A client allowlist does not stop an attacker using a stolen key through raw contract calls. This requires custody protection and, if desired, application-specific recovery/policy controls.
- Moving devices should mean generating a fresh key on the destination, signing the acceptance proof there, and authorizing rotation from the one authoritative old signer. Do not clone an LMS seed and attempt to coordinate two independent state files.
- Full signer-directory rollback or cloning cannot be made safe by application nonce checks or by this SDK. Production stateful signing needs appropriate non-exportable hardware and monotonic state.

The existing measured migration is LMS key-to-key, including separate approved LMS verifier deployments. Future ML-DSA/SLH-DSA migration uses the same account boundary only after those actual verifiers, key validation, vectors, operational requirements and independent examination pass. A prepared ML-DSA key blob must not be treated as a validated raw public key merely because its size or code hash matches an untrusted request. No such algorithm integration is currently claimed.
