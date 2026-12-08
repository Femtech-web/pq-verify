# Website playground

The demo's "Try it yourself" tab lets a visitor experience post-quantum authorization
without a terminal, copied JSON or, when the site has a sponsor, a wallet:

1. The browser creates a throwaway LMS key.
2. A factory gives that key its own standard `PQAccount` and `ProtectedCounter` on Sepolia.
3. The visitor signs "set my counter to current + 1" in the tab.
4. The sponsor (or the visitor's wallet) sends it, and the counter changes.
5. Dry runs against Sepolia show a replay and a changed instruction being refused.

Everything here is **testnet demo code**. None of it is in the npm package, and the
browser signer is not key custody.

## Why the reference account still signs in the terminal

LMS is stateful: each signature uses one of a key's one-time leaves, and signing twice
with a leaf can let an attacker forge signatures. The reference account's key is
long-lived, so its signer (`signer/`, Go) keeps a locked, fsynced, journalled leaf
counter on disk. A website cannot hold that key: anyone could take it, and a browser
offers no durable, exclusive storage for a shared counter. That flow stays available
under "See the proof → For developers".

## The browser signer

`demo/src/lib/lms/` implements RFC 8554 signing for small trees. It reproduces RFC Test
Case 2's published keys and signatures byte for byte, and its signatures verify with
both the Solidity verifier and the separately written Python examiner
(`test/BrowserSigner.t.sol`, `test/vectors/browser-signer/vectors.json`).

`DisposableSigner` holds one LMS H5/W4 key: 32 one-time signatures, a 56-byte public
key and 2,348-byte signatures.

| Risk | Handling |
| --- | --- |
| Reusing a leaf | The next leaf is reserved before any signing work and never handed out again, even if signing or sending fails. A failed send costs a leaf; it can never cause reuse. |
| Concurrent signing | Signing is synchronous, so two signatures cannot interleave in a tab. The page also disables its buttons while working. |
| Refresh, crash or closing the tab | Nothing is stored (no localStorage, sessionStorage or IndexedDB), so the key is lost, never rolled back to an older counter. The account stays on Sepolia but nobody can sign for it again. The page warns before closing once the key controls an account. |
| A second tab | Each tab makes its own key. A duplicated tab cannot copy page memory, which it could do with sessionStorage. |
| Theft | The seed is ordinary page memory: a malicious script on the page could read it. Acceptable only because the key controls a testnet counter and nothing else. |
| Exhaustion | After 32 signatures the signer refuses to sign. |

This does not meet NIST SP 800-208's requirements for stateful hash-based signatures
(no hardware module, no export or backup controls). Do not reuse it for anything of value.

## One account per visitor

`contracts/playground/PlaygroundFactory.sol` deploys, for a fresh key:

- an unchanged `PQAccount`, pinned to the deployed LMS verifier, with `maxValue` 0;
- a `ProtectedCounter` that only that account can change.

Both use CREATE2 salted by the key, so a key gets exactly one pair, and creating it for
someone else's key builds exactly what they would have built. Only the website's key
type (LMS H5/W4) is accepted, and a duplicate is refused before any CREATE2 runs. No
existing contract changed: the visitor's account is byte-identical to the reference
account. Sharing one account would need a shared key or new multi-tenant authorization
logic; separate accounts keep visitors from affecting each other.

On Sepolia a new pair costs about 9M gas (code storage dominates; about 0.00002
testnet ETH at December 2026 fees) and an increment about 0.3–0.5M.

## Sponsorship

Most visitors have no Sepolia ETH, so the site can run a relay
(`demo/server/sponsor.ts`, served by `demo/api/sponsor.ts`). It pays for two actions
and refuses everything else before a transaction exists:

| Action | Allowed only when |
| --- | --- |
| Create an account | The key is a well-formed website key with no account yet, and fewer than 100 accounts were created today (read from the factory). |
| Relay an instruction | The account was made by the factory; the target is its own counter; the call is `setNumber(current + 1)` with no ETH; `callGas` ≤ 300,000; the nonce is current and below 5; the deadline is within the hour; and a simulation succeeds, which proves the post-quantum signature. |

Before every send it also requires a gas estimate under a per-action cap (12M to
create, 1.5M to relay), a network fee under 0.05 gwei (`SPONSOR_MAX_FEE_GWEI`) and a
balance floor. Per-address request limits are best effort within one server instance.
Sends never retry automatically, except once after losing a nonce race.

The relay never signs post-quantum instructions and never sees a visitor's key. Its
own key must be a **dedicated, small-balance testnet key** (never a deployer or
anything shared): the worst case of abuse is losing that balance, after which the
page falls back to the visitor's wallet. It is off unless `SPONSOR_PRIVATE_KEY` and
`VITE_PLAYGROUND_FACTORY` (or `evidence/playground-sepolia.json`) are set.

## What the refusals show

"Try to cheat" runs `execute` as an `eth_call` against current Sepolia state, so it
shows the account's exact verdict without spending gas:

- **Send it again:** the same instruction and signature, refused with `InvalidNonce`.
- **Change it to 999:** the same signature on a new instruction with the next unused
  nonce and a live deadline, so the only problem is the signature; refused with
  `InvalidSignature`.

These are simulations, labelled as such. Mined refusals are in the recorded evidence
under "See the proof" and "ML-DSA & composite".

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
| `VITE_SEPOLIA_RPC_URL` | build | RPC for page reads |

Deploy the factory once with `node --env-file=.env --import tsx scripts/playground/deploy-factory.ts`.
It checks the verifier and the deployed runtime against local builds and writes
`evidence/playground-sepolia.json`.

## Evidence

| What | Result |
| --- | --- |
| RFC 8554 Test Case 2 keys and signatures rebuilt exactly | `demo/src/lib/lms/lms.test.ts` (9 tests) |
| Browser signatures verify onchain and in Python; altered ones fail | `test/BrowserSigner.t.sol`; examiner 1,096 checks, 0 mismatches |
| Factory behaviour | `test/PlaygroundFactory.t.sol` (7 tests); Slither: no new findings |
| Relay refuses everything outside its two shapes | `demo/server/sponsor.test.ts` (17 tests) |
| End to end on a local Sepolia fork with the real LMS verifier | Two sponsored increments (313,968 and 254,740 gas), both refusals with their exact errors, account runtime byte-identical to the reference account, 390px layout without horizontal scroll, wallet fallback without a sponsor |
