# Website playground

The demo's "Try it yourself" tab lets a visitor experience post-quantum authorization
without a terminal, copied JSON or, when the site has a sponsor, a wallet:

1. The browser creates a throwaway LMS key.
2. A factory gives that key its own standard `PQAccount` and `ProtectedCounter` on Sepolia.
3. The visitor signs "set my counter to current + 1" in the tab.
4. The sponsor (or the visitor's wallet) sends it, and the counter changes.
5. Dry runs against Sepolia show a replay and a changed instruction being refused.

Everything here is **testnet demo code**. None of it is in the npm package, and the
browser signer is an **educational, disposable signer, not key custody**.

## Why the reference account still signs in the terminal

LMS is stateful: each signature uses one of a key's one-time leaves, and signing twice
with a leaf can let an attacker forge signatures. The reference account's key is
long-lived, so its signer (`signer/`, Go) keeps a locked, fsynced, journalled leaf
counter on disk. A website cannot hold that key: anyone could take it, and a browser
offers no durable, exclusive storage for a shared counter. That flow stays available
under "See the proof → For developers".

## The browser signer

`demo/src/lib/lms/` implements RFC 8554 signing for small trees. `DisposableSigner`
holds one LMS H5/W4 key: 32 one-time signatures, a 56-byte public key, 2,348-byte
signatures. It runs inside a Web Worker (`signer.worker.ts`): the page can ask for the
public key or for a signature over a 32-byte digest, and nothing else crosses.

| Risk | Handling |
| --- | --- |
| Reusing a leaf | The next leaf is reserved before any signing work and never handed out again, even if signing or sending fails. A failed send costs a leaf; it can never cause reuse. |
| Concurrent signing | The worker handles one request at a time and signing is synchronous inside it. |
| Refresh, crash or closing the tab | Nothing is stored (no localStorage, sessionStorage, IndexedDB or cookies), so the key is lost, never rolled back to an older counter. A lost key cannot be recovered and the page says so; "Start over" makes a new one. Any account it made stays on Sepolia, unusable. |
| A second tab | Each tab has its own worker and key. A duplicated tab cannot copy worker memory. |
| Recreating a key from an old seed | Not possible through the app: the only way to get a signer is a fresh random key, and nothing records seeds. A source guard fails the build's tests if app code derives keys anywhere else. |
| Other scripts on the page | Wallet libraries and the UI run in the page; the seed lives only in the worker, whose bundle (11.5 kB) contains the signer, SHA-256 and viem byte helpers and nothing else. A malicious page script could still ask the worker to sign, and so could act for the throwaway account, but could not take the key. |
| Injected scripts | `demo/vercel.json` sets `script-src 'self'`: no inline or third-party script runs. The build has no inline scripts and no `eval`. |

This does not meet NIST SP 800-208 requirements for stateful hash-based signatures (no
hardware module, no export or backup controls). Do not reuse it for anything of value.

**Correctness evidence.** The signer rebuilds RFC 8554 Test Case 2's published keys from
their published seeds and reproduces both published signatures byte for byte (H10/W4 and
H5/W8). For a fixture key, Trail of Bits' lms-go (through the Go signer's `KeyAt`)
produces byte-identical signatures for all 32 leaves; the Solidity verifier and the Python
examiner accept all 32 and reject five altered cases. All 32 signatures of a fresh random
key pass the Python examiner.

## One account per visitor

`contracts/playground/PlaygroundFactory.sol` deploys, for a fresh key:

- an unchanged `PQAccount`, pinned to the deployed LMS verifier, with `maxValue` 0;
- a `ProtectedCounter` that only that account can change.

Both use CREATE2 salted by the key, so a key gets exactly one pair, and creating it for
someone else's key builds exactly what they would have built (tested: the victim then
controls it). Only the website's key type (LMS H5/W4) is accepted, and a duplicate is
refused before any CREATE2 runs. No existing contract changed: the visitor's account is
byte-identical to the reference account. Before using any account, the page verifies
onchain that it holds exactly the visitor's key, the factory's verifier, no ETH allowance
and its own counter.

On Sepolia a new pair costs about 9M gas (code storage dominates; about 0.00002 testnet
ETH at December 2026 fees) and an increment 0.3–0.5M.

## Interrupted sessions and slow blocks

- A sent transaction that is not in a block yet is shown as **sent and waiting, not
  failed**, with a link and "Check again", which waits on the same hash and never sends
  again.
- Before creating, the page checks whether the key already has an account and uses it
  (for example after a slow earlier transaction). A create that reverts because a racing
  create won also uses that account.
- A reverted transaction is reported as "nothing changed"; a reverted send asks for a new
  signature.
- The page warns before closing while an account or a transaction is at stake.

## Sponsorship

Most visitors have no Sepolia ETH, so the site can run a relay (`demo/server/sponsor.ts`,
served by `demo/api/sponsor.ts`). Every rule below is enforced on the server, before a
transaction exists; the page's own checks are only for display.

| Action | Allowed only when |
| --- | --- |
| Create an account | The key is a well-formed website key with no account yet, and fewer than 100 accounts were created today (read from the factory). |
| Relay an instruction | The account was made by the factory; the target is its own counter; the call data is exactly `setNumber(current + 1)`; no ETH; `callGas` ≤ 300,000; the nonce is the account's current nonce and below 5; the deadline is within the hour; and a simulation succeeds, which proves the post-quantum signature. |

Before every send it also requires: the RPC and wallet on Sepolia; a sponsor key with no
code (so no EIP-7702 delegation) holding at most 0.25 testnet ETH; a gas estimate under a
per-action cap (12M to create, 1.5M to relay); a network fee under 0.05 gwei
(`SPONSOR_MAX_FEE_GWEI`); and a balance floor. An exact repeat of a request (double
clicks, retries, racing tabs) shares one send and gets the same hash. Per-address request
limits are best effort within one server instance; the binding limits come from the chain.

Worst case at the fee ceiling: 100 accounts × 12M gas + 500 relays × 1.5M gas, about
0.1 testnet ETH per day; at December 2026 fees about 0.002. Total exposure can never exceed
the sponsor key's balance, which the relay itself caps at 0.25. Recommended funding:
0.05 testnet ETH in a **new, dedicated key**. Well-known test keys will not work: on
Sepolia they carry EIP-7702 delegations set by strangers, and the relay refuses them.

The relay never signs post-quantum instructions and never sees a visitor's key. It is off
unless `SPONSOR_PRIVATE_KEY` and `VITE_PLAYGROUND_FACTORY` (or
`evidence/playground-sepolia.json`) are set.

## What the refusals show

"Try to cheat" runs `execute` as an `eth_call` against current Sepolia state and labels
each result as a dry run:

- **Send it again:** the same instruction and signature, refused with `InvalidNonce`.
- **Change it to 999:** the same signature on a new instruction with the next unused
  nonce and a live deadline, so the only problem is the signature; refused with
  `InvalidSignature`.

Mined refusals are in the recorded evidence under "See the proof" and "ML-DSA & composite".

## Dependencies

`npm audit --omit=dev` (December 2026) reports 29 advisories (19 high, 10 moderate) from
seven root issues, all in the wallet-connection stack (wagmi connectors, MetaMask SDK,
Reown/WalletConnect): denial of service in `decode-uri-component`, `ws` and `zod`, a
`ws` memory disclosure, and a `uuid` bounds check. None allows script injection, and none
is in the signer worker or the relay. The fix is wagmi 3, which RainbowKit 2 does not
support yet; forcing major-version overrides into wallet SDKs risks breaking wallet
connection, so they are recorded here instead.

## Running it

```sh
cd demo && npm run dev     # the relay runs inside vite dev when its variables are set
```

| Variable | Where | Purpose |
| --- | --- | --- |
| `VITE_PLAYGROUND_FACTORY` | build and server | Factory address, if `evidence/playground-sepolia.json` is absent |
| `SPONSOR_PRIVATE_KEY` | server only, never `VITE_` | The relay's dedicated testnet key |
| `SPONSOR_RPC_URL` | server only | Sepolia RPC for the relay (default: publicnode) |
| `SPONSOR_MAX_FEE_GWEI` | server only | Fee ceiling (default 0.05) |
| `VITE_SEPOLIA_RPC_URL` | build | RPC for page reads (must be https in production: the CSP allows only https and wss) |

Deploy the factory once with `node --env-file=.env --import tsx scripts/playground/deploy-factory.ts`.
It checks the verifier and the deployed runtime against local builds and writes
`evidence/playground-sepolia.json`.

## Evidence

| What | Result |
| --- | --- |
| RFC 8554 Test Case 2 keys and signatures rebuilt exactly | `demo/src/lib/lms/lms.test.ts` |
| Byte-identical to lms-go on all 32 leaves | `signer/internal/hbs/browser_test.go`; a corrupted fixture signature makes it fail |
| Browser signatures verify onchain and in Python; altered ones fail | `test/BrowserSigner.t.sol`; examiner 1,124 checks, 0 mismatches |
| Leaf reservation, exhaustion, errors, worker protocol, source guards | `lms.test.ts`, `signer-protocol.test.ts` (21 tests) |
| Factory behaviour, front-running, fuzzed keys | `test/PlaygroundFactory.t.sol` (9 tests, 512 fuzz runs); Slither: no new findings |
| Relay refuses everything outside its two shapes, duplicates and races send once | `demo/server/sponsor.test.ts` (26 tests) |
| Pending, resume without resend, adoption, account verification | `demo/src/lib/playground-flow.test.ts` (11 tests) |
| End to end on a local Sepolia fork with the real LMS verifier, production build under its CSP | Pending deployment shown as waiting, then created; sponsored increment; both refusals with exact errors; start over; reload mid-deployment (fresh page, deployment still landed); no console errors or CSP violations; 390px layout; wallet fallback without a sponsor |
