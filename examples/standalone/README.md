# Standalone packed-library consumer

This is a fresh AI developer integration exercise for an experimental library. It is not a human adoption study, professional audit, production wallet or framework integration.

Requirements: Node 22+, npm, Go 1.24+, Forge/Anvil and Solidity 0.8.28. From this directory:

```sh
node reproduce.mjs /absolute/path/to/pq-verify-0.1.0.tgz
```

The provider preserved the exact independently tested r3 archive at
`../../.cache/releases/r3/pq-verify-0.1.0.tgz`. To create a new candidate from the
provider checkout, run `npm pack --pack-destination /absolute/existing/directory`
there and pass that actual tarball to this runner.

The runner installs that actual archive, typechecks public SDK imports with strict TypeScript and declaration checking, compiles the package contracts in this project, builds the package's Go signer using task-local Go caches, creates new disposable LMS keys and starts its own local Anvil chain. It stops Anvil after testing. Initial setup downloads npm/Go dependencies and may download the compiler. A sandbox can require permission for dependency downloads, binding localhost and RPC access.

`ApprovalJournal` uses a constructor-configured trusted ERC-7913 verifier and 56-byte key. Its own EIP-712 `SetNumber(number,nonce,deadline)` digest binds chain and application. It accepts only exact ERC-7913 success magic, handles verifier failure, uses a fixed verification gas budget and enforces nonce/deadline. It does not import PQAccount or Zama. The package SDK's generic key inspection, signer encoding, onchain verification and Node signing helpers are used through exported package paths; the account-specific digest helpers are not needed for this application.

The test checks independent offchain/onchain digest equality, direct cryptographic validity, the configured trust policy and actual mined receipts/state for a successful action plus wrong key, modified number, other application domain, other chain domain and replay. Every negative case is simulated to check the specific revert selector, then broadcast with explicit gas to produce a mined reverted receipt; state is compared before and after.

The final release-r3 run passed on 2026-12-07 with SHA256 `791d400fd9d508e75f941c8a3cb62123d4bd89fa84996d756384b2b722104296`. `results-r3.json`, `reproduce-r3.log` and `release-r3.sha256` preserve that run. `results.json`, `reproduce.log` and `release.sha256` are overwritten by the next run. Signing state stays in `.secrets/` and is never rewound. Each runner invocation creates a new key directory and disposable chain.

To preserve this fixture, copy the files listed in `PRESERVE_FILES.txt`. Do not copy `.secrets/`, `.bin/`, Go/npm caches, extracted `package/`, `node_modules/`, `out/` or `forge-cache/`. The fixture needs only the supplied release archive and public dependency/tool downloads; it never references a maintainer source tree or deployment artifacts.
