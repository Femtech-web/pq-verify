# Changelog

All notable changes are recorded here. This project follows
[Semantic Versioning](https://semver.org/); `0.x` releases may contain breaking
changes.

## 0.1.0 — 2026-12-07

First public release candidate. Experimental and unaudited.

### Solidity

- `LMS` and `HSS` libraries: RFC 8554 verification for SHA-256 M32/N32 parameter
  sets (LMS types 5–9, LM-OTS types 1–4, HSS 1–8 levels), using the SHA-256
  precompile. Strict length and type parsing; every rejection returns a
  `VerifyStatus` reason.
- `ERC7913LMSVerifier` and `ERC7913HSSVerifier`: stateless ERC-7913 verifiers.
- `PQAccount` reference account and `ProtectedCounter` demo target.
- The experimental ML-DSA-44 adapter moved to `contracts/experimental/` and is
  not included in the npm package.

### TypeScript SDK (`pq-verify`)

- Root entry is platform-neutral (safe for browsers and bundlers):
  authorization digests, account preparation, LMS key inspection, onchain
  verification and signer-rotation preparation.
- Node-only subpaths: `pq-verify/signer` (wraps the `pq-lms` development signer)
  and `pq-verify/submission` (local outbox for pre-signed relay transactions).
- `pq-verify` CLI: `parameters`, `inspect`, `digest`.
- `viem` is a peer dependency (`^2.25.0`). ESM only; Node.js 22 or later.

### Signer

- `pq-lms` Go development signer (H10/W4, 1,024 leaves, 8 reserved for rotation)
  ships as source under `signer/`.

### Fixed

- The Go keystore refuses to sign on a closed handle, and journal records can no
  longer be overwritten. Before, misusing two handles in one process could release
  one leaf for two digests (not reachable through the `pq-lms` CLI).

### Known issues

- `PQAccount` does not sign a gas amount, so a relayer can starve a target's inner
  call if the target catches that failure instead of reverting. Only authorize
  targets that revert on failure. A signed gas field is planned for the next
  release; it changes the authorization digest.
- `PQAccount` accepts any verifier address that has code, including an
  EIP-7702-delegated account whose code its ECDSA key can change. Use only immutable
  verifier contracts.

### Breaking changes from the pre-release archives

- `signDigest` is no longer exported from the package root; import it from
  `pq-verify/signer`.
- `supportedParameters` no longer lists ML-DSA-44.
