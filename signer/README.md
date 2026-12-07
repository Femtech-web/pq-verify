# Development LMS signer

This is a software development signer, adapted from Bedrock commit
`69ea4b2e1044322dc72c3c702e29fcea08f30b97` (MIT, copyright 2026 Femtech-web).
Cryptographic operations use pinned Trail of Bits `lms-go`
`v0.0.0-20250218220503-d2f2806cebf9`; provenance is preserved in `go.mod` and `go.sum`.
This is not a professionally audited signer and does not meet NIST SP 800-208
hardware requirements. Use development/testnet keys only.

From this directory:

```sh
go build -o pq-lms ./cmd/pq-lms
./pq-lms parameters
./pq-lms keygen --dir .secrets/example
./pq-lms status --dir .secrets/example
./pq-lms pubkey --dir .secrets/example
./pq-lms inspect --public-key 0xPUBLIC_KEY
./pq-lms sign --dir .secrets/example --digest 0x32_BYTE_DIGEST
./pq-lms verify --public-key 0xPUBLIC_KEY --digest 0x32_BYTE_DIGEST --signature 0xSIGNATURE
go test -race ./...
# Research checkout only: public RFC fixtures are not shipped in the npm package.
go run ./cmd/pq-lms rfc-check --vectors ../test/vectors/rfc8554/vectors.json
```

Replace the illustrative hex placeholders. Commands emit JSON to stdout; errors
use stderr and a nonzero exit status. A public key/signature is not a private seed.
No command prints the private seed. `verify` verifies the exact 32 digest bytes,
without adding an Ethereum personal-message prefix or hashing them again.

The user-facing signer generates only `LMS_SHA256_M32_H10` with
`LMOTS_SHA256_N32_W4` (types 6/3): a 56-byte public key, 2,508-byte signature,
and 1,024 one-time leaves. Eight leaves are reserved for rotation, leaving 1,016
ordinary actions. `sign --rotation` permits those eight leaves, but does not inspect
the digest: the operator must prepare the correct onchain rotation authorization.
Internal H5 keys keep lifecycle tests fast; this is not an additional advertised
CLI parameter set. Public verification accepts the Solidity library's SHA-256/M32
LMS type range 5–9 and LM-OTS type range 1–4. HSS signing is not implemented.

## Local state rules

`key.json` contains secret material. `state.json` and `journal/` record leaf use.
One exclusive filesystem lock excludes another process using the same directory;
a mutex serializes goroutines sharing a handle. Before computing a signature,
the signer atomically writes and fsyncs the advanced leaf counter, then fsyncs
the directory. It persists the complete signature before releasing it.
A reservation remains consumed after interruption. There is no reclaim or
restore command. Losing `state.json` fails closed: retire this key and rotate
using another previously authorized recovery path, or rebuild only with an
external trustworthy monotonic record under expert supervision.

Retrying exactly the same digest returns the saved signature without consuming
another leaf. A new deadline, nonce, target or payload is a new digest and consumes
a new leaf even when the earlier transaction never lands. Failed transactions do
not refund signing capacity. `status` reports the next leaf after checking both
state and journal; an intact journal prevents state-only rollback from reissuing
released leaves. An intact state prevents journal deletion from rewinding the
counter. Journal leaf names and embedded signature indices must agree. Every
complete journal record must also cryptographically verify against its recorded
digest and public key; corruption in an unrelated record stops new signing.

There is no dependency on a QoreChain contract or blockchain high-water marker.
The application nonce and signing index serve different purposes. An account
nonce prevents replay of an accepted action; it cannot prevent two signatures
being exposed from one LMS leaf before either action lands.

## Operational limits

- Never clone the seed/key directory or run it on two machines. Local locks cannot
  coordinate copies. `TestResidualClonedDirectoryReusesLeaf` demonstrates this.
- Never restore a snapshot of all signing state. Full rollback can reuse leaves.
  `TestResidualFullDirectoryRollbackReusesLeaf` deliberately demonstrates that
  unresolved risk; a passing residual test is evidence of the limitation.
- An attacker with local write access can corrupt or roll back secret state.
  File permissions, local trusted storage and exclusive operator control are
  assumptions. The key file is plaintext mode 0600, not encrypted hardware.
- Filesystem durability depends on fsync/rename semantics being honored. Network
  filesystems, VM rollback, sync clients and storage-controller behavior are not
  covered by this development implementation.
- Do not close a handle or change crash injection concurrently with signing.
- Key exhaustion is terminal for new digests. Rotate before ordinary capacity
  is exhausted. Cached signatures remain retrievable for idempotent retries.

The source retains the vector generation tools for independently comparing the
Solidity verifier against lms-go. Those tools create public test fixtures from
fresh disposable keys and do not use an operator keystore. They are not a safe
production signing API.

For fault-by-fault guarantees, actual OS-process crash/concurrency tests, and the
required manual recovery actions, see [signer operations](../docs/SIGNER_OPERATIONS.md).
