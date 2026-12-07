# Outsider installation review, 2026-12-07

A separate AI agent acting as a developer new to the project installed the packed
npm tarball into a fresh project and followed only the shipped README, `SECURITY.md`,
`CHANGELOG.md`, `contracts/README.md`, `signer/README.md` and the linked integration
and algorithm guides. It did not read the repository's source, tests or examples.

## What worked

- Installing the tarball with `viem`; strict TypeScript (NodeNext, `skipLibCheck`
  off); importing the root and all four subpaths. The browser-safe entries import only
  `viem`.
- The CLI `parameters`, `inspect` and `digest` commands; `digest` matched the
  contract's `authorizationDigest`.
- Building `pq-lms` from the package, key generation, signing (2,508 bytes),
  idempotent re-signing and local verification.
- Compiling a contract that imports the verifier with the documented remapping,
  verifying a real signature on a local chain and rejecting a changed digest or
  signature.
- Deploying `PQAccount` and `ProtectedCounter`, executing one authorized call, and a
  refused replay with `NONCE_CHANGED` from the SDK.
- Matching the live Sepolia verifier's bytecode with a local build.

## Problems found and how they were resolved

| Problem | Resolution |
| --- | --- |
| Docs linked from the npm README are unreachable while the repository is private | Release checklist: make the repository and tag public before publishing |
| `signer/README` told installed users to build and create keys inside `node_modules` | Build commands now write into the project (`go build -C … -o "$PWD/pq-lms"`), with a warning |
| Signer README cited tests that the package does not ship | Marked "repository only" |
| A leftover sentence about QoreChain | Removed |
| No deployment steps for `PQAccount` | `forge create` sequence added and tested |
| Gas example said 1M while W8 needs about 1.7M | Clarified in the README and integration guide |
| `cancun` was justified by the SHA-256 precompile; the real reason is `MCOPY` | Corrected |
| Repository-only paths shown in the npm README | Labelled |
| The Foundry profile needed to reproduce deployed bytecode was not stated | Added |
| CLI input file format undocumented | Example added |
| CHANGELOG said "unreleased" | Dated |
| `forge install` route caveats | Clarified (tag must be public; git checkout also contains `contracts/experimental/`) |
| TypeScript `moduleResolution` requirement undocumented | Documented |
| `expectedChainId` undocumented; README snippet omitted `assertAuthorizationCurrent` | Both added |
| "shows how to turn a valid signature into a safe authorization" overstated | Now "one tested authorization pattern" |

The signer's JSON uses `otsType` where the SDK uses `lmotsType`; this is now noted in
the signer README rather than changing the CLI's output format.
