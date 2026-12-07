# Changelog

All notable changes are recorded here. This project follows
[Semantic Versioning](https://semver.org/); `0.x` releases may contain breaking
changes.

## 0.1.0 — unreleased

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

### Breaking changes from the pre-release archives

- `signDigest` is no longer exported from the package root; import it from
  `pq-verify/signer`.
- `supportedParameters` no longer lists ML-DSA-44.
