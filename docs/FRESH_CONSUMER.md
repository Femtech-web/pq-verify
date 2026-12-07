# Fresh packed-library consumer exercise

On 2026-12-07 a fresh independent AI developer integrated the actual local release archive into a new application, compiled its packaged contracts, built its packaged development signer, and performed a permitted local Anvil state change. Wrong-key authorization, a modified instruction and replay were rejected in actual mined transactions. Other-application and other-chain EIP-712 domain checks also rejected mined transactions.

This is one AI integration exercise, not a human adoption study, customer interview, framework certification or professional security audit. It supports the narrow claim that the documented standalone development flow was usable by this consumer. It does not establish production readiness, custody safety, market demand or compatibility with Safe, OpenZeppelin accounts, ERC-4337, Zama or other signature families.

## Artifact and isolation

Final tested artifact:

```text
/private/tmp/pq-verify-release-r3/pq-verify-0.1.0.tgz
SHA256 791d400fd9d508e75f941c8a3cb62123d4bd89fa84996d756384b2b722104296
```

The maintainer preserved that exact tested archive at
`.cache/releases/r3/pq-verify-0.1.0.tgz` in the project workspace and copied only
the allowlisted fixture source/public results into `examples/consumer`.
The final maintainer package/retest is separately recorded in
`evidence/release-package.json`; it does not rewrite this independent r3 result.

The application was created with `mktemp -d /private/tmp/pq-verify-adopter-XXXXXXXX`, yielding `/private/tmp/pq-verify-adopter-2bthiIfX`. The consumer first read the tarball's README, `docs/ADOPTION.md`, `docs/INTEGRATION.md` and signer README, then the packaged public declarations, package metadata and adapter/interface. It installed the real archive with npm. An initial r2 run passed; when the maintainer supplied r3, the consumer read r3's integration documentation, force-reinstalled that actual archive and reran its complete fixture with fresh keys and a new chain.

No provider internal `src/`, `test/`, `out/`, `.cache/`, `.secrets/`, other-chat reports or existing live keys were read or used. Only this report was written in the provider tree. The fixture used public installed package exports and sources, public dependency downloads and its own generated artifacts. There was no external contact, publication, Sepolia/mainnet transaction or live funding. Anvil used its public disposable test mnemonic and bound only `127.0.0.1` with chain ID 31337.

## Application and public API

The consumer wrote `contracts/ApprovalJournal.sol`, rather than using PQAccount or the Zama example. A deployed packaged `ERC7913LMSVerifier` and newly generated trusted 56-byte LMS public key are configured in the application constructor; requests cannot select a different verifier/key. The application checks an independently implemented EIP-712 `SetNumber(uint256 number,uint256 nonce,uint256 deadline)` digest with name/version, chain ID and its own address in the domain. It enforces the nonce and deadline, supplies a 1,000,000-gas verifier budget, catches verification reverts and requires exact `0x024ad318` success magic before changing state.

The consumer imported `inspectLmsKey`, `supportedParameters`, `encodeSigner`, `verifyOnchain` and `ERC7913_MAGIC` from `pq-verify/authorization`, `signDigest` from `pq-verify/signer`, and checked the root export of `signDigest`. Own application digests used viem EIP-712 tooling and matched the deployed application's digest exactly. Account-specific SDK authorization/migration helpers and the optional submission outbox were not exercised at runtime.

`tsc --noEmit` passed with strict mode and `skipLibCheck: false`. Foundry compiled five files from this application's source/import graph using Solc 0.8.28, Cancun, optimizer enabled with 200 runs. The packaged Go signer was built into this project's `.bin/pq-lms`; the final runs explicitly used this project's `.gocache` and `.gomodcache`. New trusted and untrusted H10/W4 development keys produced the documented 56-byte public keys and 2,508-byte signatures. No provider-generated deployment artifact was used.

Observed tools: Node 23.5.0, npm 10.9.2, Go 1.24.3, Forge/Cast/Anvil 1.4.4-stable, TypeScript 5.9.3, tsx 4.23.15, Node declarations 22.20.7 and the package's viem 2.58.10 dependency.

## Final r3 onchain outcomes

The final application address was `0xe7f1725e7734ce288f8367e1bb143e90bb3f0512`; its trusted verifier was `0x5fbdb2315678afecb367f032d93f642f64180aa3`. These are disposable local addresses, not live deployments.

Before policy tests, the SDK's direct verifier check returned true for the trusted signature under the trusted key. The independently generated wrong-key signature also verified cryptographically under its own untrusted key, but returned false under the configured trusted key. Thus the wrong-key negative control exercised the distinction between valid cryptography and application authority.

Each negative call was first checked for its specific revert selector via `eth_call`, then force-broadcast with explicit gas. Every receipt was mined with reverted status and each application's number/nonce were checked unchanged around the failed transaction.

| Case | Mined result | Policy error | Gas used |
| --- | --- | --- | ---: |
| Valid signature from untrusted key | Reverted | `InvalidAuthorization` | 269,342 |
| Trusted signature submitted for number 43 instead of signed 42 | Reverted | `InvalidAuthorization` | 248,465 |
| Same signature sent to another application | Reverted | `InvalidAuthorization` | 248,465 |
| Trusted signature over a different chain-ID domain | Reverted | `InvalidAuthorization` | 252,624 |
| Authorized number 42, nonce 0 | Success | — | 275,291 |
| Exact successful instruction replayed | Reverted | `BadNonce` | 64,474 |

The accepted instruction changed number `0 → 42` and nonce `0 → 1`. The replay left final state at number 42 and nonce 1. The successful transaction hash was `0x7c381415f6c7744798e8e9ebd297b83f8ad3a762b4ca9ad708ae3920e287d8cf`; replay refusal was `0xd54c972ff7264c5e6f68050c21f75c3bac48ab8b45e25a9a0fe045dc316442d8`. These local hashes cannot be looked up on a public explorer. Full hashes for every case are retained in the fixture's `results-r3.json`.

Gas here is total mined transaction gas for this consumer and these fresh H10/W4 signatures, not isolated verifier execution, a broad benchmark or a guaranteed bound for other parameters. Two distinct trusted digests consumed two leaves; the untrusted key consumed one. Reusing the same signature across negative submissions did not call the signer again. The local chain was stopped after the runner completed.

## Reproduction and actual setup friction

From a copy of the consumer source files, run:

```sh
node reproduce.mjs /absolute/path/to/pq-verify-0.1.0.tgz
```

The runner executes the following real sequence, derives paths from its own directory, records commands/output in `reproduce.log`, chooses a free local port and stops its own Anvil process in `finally`:

```sh
npm install --force --no-audit --no-fund /absolute/path/to/pq-verify-0.1.0.tgz
npm install --save-dev --no-audit --no-fund typescript@5.9.3 tsx@4.23.15 @types/node@22.20.7
npm run typecheck
forge build --force
# Working directory: node_modules/pq-verify/signer; both caches are consumer-local.
GOCACHE="$CONSUMER/.gocache" GOMODCACHE="$CONSUMER/.gomodcache" go build -o "$CONSUMER/.bin/pq-lms" ./cmd/pq-lms
.bin/pq-lms keygen --dir .secrets/NEW_RUN/trusted
.bin/pq-lms keygen --dir .secrets/NEW_RUN/untrusted
anvil --host 127.0.0.1 --port FREE_PORT --chain-id 31337 --hardfork cancun --silent
RPC_URL=http://127.0.0.1:FREE_PORT KEY_ROOT=.secrets/NEW_RUN npm test
```

The runner also sets npm's cache to `.npm-cache` and generates new signing directories each invocation, without cloning or rewinding an existing key. Initial independent setup encountered these environment failures before the final successful run:

| Command | Actual error/outcome | Resolution |
| --- | --- | --- |
| Default-cache `npm install` | `EPERM`, `mkdtemp /Users/mac/.npm/_cacache/tmp/...`; npm printed a root-owned-cache explanation | Stopped the stalled original attempt; retried with permission and project-local npm cache. Install succeeded; npm reported zero known vulnerabilities at that time. |
| Project-cache Go build in sandbox | `lookup proxy.golang.org: no such host` downloading pinned `lms-go` | Retried with required permission. One retry initially omitted cache environment variables; the binary was rebuilt explicitly with both project-local caches before use and in every final runner execution. |
| Initial `forge build` | Compilation succeeded; signature-cache flush warned `Operation not permitted` for a home-directory Foundry cache | Final full run compiled successfully with permission. Non-failing lint notes concern the consumer's naming, import used to compile the adapter and ordinary `abi.encode` hashing. |
| Starting local Anvil in sandbox | `Operation not permitted (os error 1)` | Retried with permission; disposable local chain started. |
| Initial sandboxed `npm test` RPC | `connect EPERM 127.0.0.1:18547` | Retried with permission; actual receipts and state checks passed. |

These were sandbox/network/filesystem restrictions, not package defects. Anvil 1.4.4 also logged that viem's optional `eth_fillTransaction` method was unsupported; viem fell back automatically and transactions succeeded.

No missing runtime dependency, declaration, Solidity import or signer build dependency blocked the documented installed-consumer route. The package correctly installed its pinned viem dependency; the application added its own TypeScript tooling. The supported distinction between generic verifier helpers and PQAccount-specific authorization helpers was clear after reading `INTEGRATION.md`. The root README explicitly labels later examples as research-checkout material; those `src/index.ts`/`scripts/demo.ts` links are not installed examples. The signer README's `rfc-check --vectors ../test/vectors/...` example points outside the shipped archive and could be labeled checkout-only more clearly; it was not needed for this integration. No release repair was needed for the exercised standalone route.

## Retained fixture and limits

The complete consumer is `/private/tmp/pq-verify-adopter-2bthiIfX`. `PRESERVE_FILES.txt` lists the source/configuration and public r2/r3 result/log/checksum files suitable for preservation as `examples/consumer`. Do not copy `.secrets`, `.bin`, caches, extracted `package`, `node_modules`, `out` or `forge-cache`; the source runner rebuilds everything and generates fresh keys. The consumer source does not depend on a provider checkout.

The checks cover one local EIP-712 instruction policy, the packaged LMS adapter and development H10/W4 signer. They do not test hardware key custody, loss/recovery/rotation, expiration rejection, malformed-input breadth, HSS, broader LMS parameters, all SDK workflows, browser bundling, concurrent mutation or outbox durability, remote forks, gas economics, production deployment or a professional cryptographic review. The revision's account-preparation, migration and outbox fixes were outside this standalone application's runtime path, though the imported public declarations typechecked.
