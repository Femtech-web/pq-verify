# Changelog

All notable changes are recorded here. This project follows
[Semantic Versioning](https://semver.org/); `0.x` releases may contain breaking
changes.

## Unreleased

### Repository only (not in the npm package)

- Website playground: an in-browser RFC 8554 LMS signer for throwaway H5/W4 keys,
  `PlaygroundFactory` (one standard `PQAccount` and counter per key) and a narrowly
  restricted sponsored relay. See `docs/PLAYGROUND.md`.

### Fixed

- `SECURITY.md` in 0.2.0 still said `PQAccount` does not sign a gas amount. It does
  since 0.2.0; the text now says so.

## 0.2.0 — 2026-12-08

Experimental and unaudited. Supersedes 0.1.0: do not build on 0.1.0, whose account
does not sign a gas amount.

### Breaking changes

- **`PQAccount` signs the target call's gas.** `execute` takes a `callGas` argument
  between `data` and `actionNonce`, the EIP-712 `Call` type includes it, and the
  domain version is `"2"`. Before calling the target the account checks that the
  remaining gas covers `callGas` (allowing for the 63/64 rule) and otherwise reverts
  with `InsufficientGas()`, leaving the instruction unused. A relayer can no longer
  starve a target that catches its own failures. Signatures made for 0.1.0 accounts
  do not verify on 0.2.0 accounts.
- `prepareAuthorization` requires `callGas`; `Authorization` and submission records
  carry it.

### Added

- `estimateCallGas(client, account, call)` measures the target call on the live chain
  and adds headroom.
- `rotationCallGas(currentKey, nextKey, wordGas?)`: the per-word cost is now a
  parameter, because chains that price new state higher (Sepolia since late 2026:
  about 105,000 gas for a first storage write) need far more than the Cancun default.
- `ERC7913CompositeVerifier` (research, repository only): accepts a digest only when
  both a secp256k1 ECDSA signature and an ML-DSA-44 signature over it are valid.
- Sepolia evidence for the 0.2.0 account (LMS) and for one account moving LMS →
  ML-DSA-44 → composite, each with an independent examiner.
- Hand-drawn architecture diagrams in `docs/images/`.

### Changed

- forge-std is a pinned git submodule (v1.11.0) instead of a vendored copy. Clone
  with `--recurse-submodules`.
- The Philogy benchmark was removed; only this project's code remains in the tree.
- The 0.1.0 evidence moved to `evidence/history/v0.1.0/`.

### Known issues

- `PQAccount` accepts any verifier address that has code, including an
  EIP-7702-delegated account whose code its ECDSA key can change. Use only immutable
  verifier contracts.
- `estimateCallGas` can under-estimate for targets that behave differently when
  called with less gas, and `callGas` must fit under the chain's transaction gas cap.

## 0.1.0 — 2026-12-07

Published to npm on 7 December 2026 and superseded by 0.2.0 the next day: its account
did not sign a gas amount (see Known issues below). Experimental and unaudited.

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
