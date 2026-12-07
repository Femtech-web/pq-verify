# pq-lms: development LMS signer

`pq-lms` creates LMS keys and signs 32-byte digests for PQ-Verify. It is a
**development and testnet tool**: the seed is stored in a local file, and it does not
meet NIST SP 800-208's hardware requirements. It has not been audited.

Cryptography comes from Trail of Bits'
[`lms-go`](https://github.com/trailofbits/lms-go), pinned in `go.mod`/`go.sum`. The
signer is adapted from Femtech-web's Bedrock (MIT).

## Build

Requires Go 1.24+ and a local Unix filesystem with working `flock` and `fsync`.

```sh
# From a project that installed the npm package: build into your project, not node_modules.
go build -C node_modules/pq-verify/signer -o "$PWD/pq-lms" ./cmd/pq-lms

# From a clone of the repository:
go build -C signer -o "$PWD/pq-lms" ./cmd/pq-lms
```

Keep the binary and every key directory out of `node_modules` (reinstalling deletes
them) and out of version control.

## Commands

All commands print JSON to stdout; errors go to stderr with a nonzero exit code. No
command ever prints the private seed.

| Command | Purpose |
| --- | --- |
| `pq-lms keygen --dir DIR` | Create a new H10/W4 key in an empty directory and print its public key |
| `pq-lms pubkey --dir DIR` / `status --dir DIR` | Show the public key, next leaf and remaining capacity |
| `pq-lms sign --dir DIR --digest 0x…` | Sign 32 digest bytes with the next unused leaf |
| `pq-lms sign --dir DIR --digest 0x… --rotation` | Same, allowed to use the 8 leaves reserved for key rotation |
| `pq-lms verify --public-key 0x… --digest 0x… --signature 0x…` | Verify a signature locally |
| `pq-lms inspect --public-key 0x…` | Decode a public key's parameters |
| `pq-lms parameters` | Show the signer's and the verifier's supported parameters |

`sign` signs the exact 32 bytes it is given, with no Ethereum `personal_sign` prefix.
In JSON output the LM-OTS type is called `otsType`; the SDK calls it `lmotsType`.

## Keys and capacity

Keys use `LMS_SHA256_M32_H10` with `LMOTS_SHA256_N32_W4` (types 6/3): a 56-byte public
key, 2,508-byte signatures and 1,024 one-time leaves. The last 8 leaves are reserved
for `--rotation`, leaving 1,016 for ordinary actions. When ordinary leaves run out,
signing stops; rotate to a new key before then. HSS signing is not implemented.

## State rules

An LMS leaf must sign exactly one message. The signer enforces this for one key
directory on one machine:

- A file lock stops two processes using the same directory at once.
- Before signing, the next leaf is reserved and written to disk (`fsync`). A crash
  after that point burns the leaf; it is never handed out again.
- Every signature is saved in `journal/` before it is returned. Signing the same digest
  again returns the saved signature without using a new leaf. Any other change (a new
  deadline, nonce or calldata) is a new digest and uses a new leaf, even if the earlier
  transaction never landed.
- A missing, corrupt or mismatched state or journal stops signing.

What it **cannot** protect against:

- **Copies.** Never copy, sync or back up a live key directory and sign from the copy,
  and never run one seed on two machines. Two copies can sign different messages with
  the same leaf, which can let an attacker forge signatures.
- **Rollback.** Restoring an older snapshot of the whole directory can reuse leaves.
- **A hostile machine.** Anyone who can write to the directory can corrupt or roll back
  its state. The key file is plaintext (mode 0600).

If state is lost, retire the key and rotate to a new one through an authorized path.
Do not try to rebuild state from memory or from chain data: a signature can be revealed
without ever being mined.

## Tests (repository only)

The npm package ships the signer's source without its tests. In a clone of the
repository:

```sh
cd signer
go test -race ./...
go run ./cmd/pq-lms rfc-check --vectors ../test/vectors/rfc8554/vectors.json
```

The tests run real OS processes, crash the signer at each stage, race workers for the
last leaves and corrupt the journal. Two tests,
`TestResidualClonedDirectoryReusesLeaf` and `TestResidualFullDirectoryRollbackReusesLeaf`,
deliberately show the copy and rollback limits above. Details are in
[docs/SIGNER_OPERATIONS.md](../docs/SIGNER_OPERATIONS.md).
