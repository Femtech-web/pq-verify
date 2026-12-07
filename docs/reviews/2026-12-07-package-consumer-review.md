# Package consumer integration review

> **Resolved.** The missing `dist/` entry reported here was fixed by building in
> `prepack`. `make verify-package` now checks every packed tarball from a fresh
> project outside the repository.

Date: December 7, 2026. Status: initial package blocker reproduced; clean consumer retry pending a packaging fix.

This is a consumer-path exercise by a separate AI reviewer, not a human adoption study, professional audit, or independent production integration. The reviewer had previously inspected project internals during security review, so cannot honestly be described as unfamiliar with the project. For this exercise the reviewer restricted new investigation to the published README, package metadata, and the actual packed archive. A fresh reviewer without that prior context should perform the retry.

## Attempt and evidence

The exercise used a fresh directory outside the repository:

```text
/private/tmp/pq-verify-consumer-xartnaaw
```

From the repository root, the reviewer ran the local equivalent of:

```sh
npm pack --ignore-scripts --json --pack-destination /private/tmp/pq-verify-consumer-xartnaaw
```

No registry publication occurred. The resulting `pq-verify-0.1.0.tgz` was 1,365,580 bytes, with 133 files and 6,523,589 unpacked bytes. The npm file manifest is retained as `pack-manifest.json` in that temporary directory. The archive contains Solidity adapters/interfaces/core, TypeScript source and Go signer source. It contains neither `dist/index.js` nor `dist/index.d.ts`.

The reviewer extracted only the actual archive and exposed its package directory as `node_modules/pq-verify` in the fresh consumer. Node's normal package resolution then ran:

```sh
node --input-type=module -e "await import('pq-verify');"
```

Result: exit status 1, `ERR_MODULE_NOT_FOUND`, identifying the missing installed entry:

```text
node_modules/pq-verify/dist/index.js
```

This was a package-entry resolution check against the real archive, not a successful `npm install` or dependency-installation test. It conclusively reproduces the absent exported entry before dependent SDK imports can be resolved. No internal SDK source, repository `out/` artifact, test harness, private key, or Zama dependency was used to bypass the failure.

## Findings

| ID | Finding | Impact and proposed disposition |
| --- | --- | --- |
| C1 | `package.json` exports `./dist/index.js`, but the actual tarball does not contain that file. | Blocks the normal JavaScript SDK import. Include built distribution output deliberately in the package, verify the exact archive, and retry in a clean consumer. A repository build alone is insufficient if npm still excludes its output. |
| C2 | The archive has no generated SDK declarations and package metadata has no explicit public type entry. | A typed consumer path is not established. Ship declarations with the public SDK and test a minimal TypeScript consumer against the archive. |
| C3 | README examples import `./src/index.js` and `./contracts/...`; the full example points to repository-only development paths. | The documented flow explains a checkout, not installation into another application. Document installed-package SDK/Solidity import paths, supported compiler versions, the signer prerequisite, and one complete package-only example. |
| C4 | The default archive includes the repository's tests, evidence, benchmarks, examiner and third-party material. | Not itself a security failure, but the release boundary is unclear and larger than a minimal verifier/SDK package. Deliberately specify shipped files and preserve necessary licensing/attribution. |

`private: true` is an intentional publication guard. It does not prevent local `npm pack` or installation from a tarball and is not the cause of C1. Removing it is not required for the authorized exercise; registry publication still requires explicit user authorization.

The published README and packaged signer README clearly state the development/testnet status, lack of professional audit, supported initial LMS parameters, application-policy responsibilities, and the distinction between account nonces and LMS one-time signing indices. The signer documentation explains local state, crash reservations, cloning/rollback limitations and its Go toolchain requirement. Those disclosures are useful, but do not substitute for a successful installed integration.

## What remains untested

**December 7 follow-up:** The initial findings below are preserved as a record of
the failed archive. They have been addressed by explicit built JS/declaration
contents and installed-package documentation. A fresh AI consumer then completed
the actual r3 package-only integration, strict typecheck, shipped contract/signer
build, protected state change and five mined refusal cases. See
[FRESH_CONSUMER.md](FRESH_CONSUMER.md) and `examples/consumer`; that closes this
specific retry gate, without establishing human adoption or professional audit.

No complete external consumer application was implemented after the missing entry was confirmed. Installation, TypeScript compilation, deployment, accepted application state change, replay refusal and modified-instruction refusal remain pending for a fresh package-only retry. No claim of successful third-party adoption is made. The existing repository and live Sepolia evidence do not satisfy this separate package-consumer gate.

The retry should pack the repaired release, install that tarball in another new directory, and use only its README/public API and shipped contracts/signer. A minimal application may approve the ERC-7913 verifier/key directly and implement its own domain separation and nonce policy; it should not be forced to import the reference PQAccount or Zama example. Record actual commands, failures, corrected documentation/API behavior, state changes and rejection results.
