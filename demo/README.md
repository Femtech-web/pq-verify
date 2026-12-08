# PQ-Verify web demo

Web demo: [https://pq-verify-demo.vercel.app](https://pq-verify-demo.vercel.app)

A small page showing that a counter on Ethereum Sepolia only changes after an
LMS (RFC 8554) post-quantum signature is verified onchain. Experimental and
unaudited.

It uses the published `pq-verify` package only (the root entry, which is
browser-safe). It contains no cryptography of its own and never handles a signing
key.

## Three views

**Try it yourself (no install).** The browser makes a throwaway LMS key, a factory
gives it its own `PQAccount` and counter on Sepolia, and the visitor signs and sends
increments, then sees a replay and a changed instruction refused. A sponsor pays the
gas when the site has one; otherwise the visitor's wallet does. The key lives only in
the tab and is not key custody. Design, limits and evidence:
[docs/PLAYGROUND.md](../docs/PLAYGROUND.md).

**See the proof (read-only, no wallet).** Replays the recorded 8 December 2026
Sepolia transaction from `evidence/sepolia.json`. The browser recomputes the
signed digest with the SDK and asks the deployed verifier, via `eth_call`, whether
the recorded signature is still valid. It also simulates replaying the
instruction against current state (refused with `InvalidNonce`) and checks whether
the same signature works for a different number (rejected by the verifier). Nothing
is signed or sent.

**For developers: sign with the command-line signer** (under "See the proof"). The key holder signs "set the counter
to current + 1" on their own machine and pastes the resulting public JSON. The page
checks scope (only this counter, this account, Sepolia, zero ETH), account state,
the signature (via the verifier) and a dry run of `execute`. Only then can a
connected wallet relay it. Without the account's LMS key, nobody can produce a valid
instruction; visitors can only use the read-only mode.

**ML-DSA & composite (read-only, no wallet).** Shows the Sepolia account that moved
from LMS to ML-DSA-44 to a composite ECDSA + ML-DSA-44 key (`evidence/mldsa-sepolia.json`).
The browser asks the deployed verifiers whether the recorded ML-DSA-44 and composite
signatures are valid, and whether breaking one byte of either composite half is
rejected. Every mined step links to its transaction.

## Run it

```sh
make verify-demo                   # from the repository root: packs the SDK, installs it,
                                   # runs the tests and builds the page
cd demo && npm run dev             # or: npm run preview
```

The page reads Sepolia through a public RPC; override it with
`VITE_SEPOLIA_RPC_URL`. Wallets connect through RainbowKit and wagmi. Browser
extension wallets (MetaMask, Rabby, Coinbase, any injected wallet) work out of
the box; set `VITE_WALLETCONNECT_PROJECT_ID` to also offer WalletConnect wallets.

## Sign an increment (key holder only)

```sh
PQ_LMS_BIN=../signer/pq-lms PQ_LMS_KEY_DIR=/path/to/account/key \
  npm run sign-increment > authorization.json
```

`scripts/sign-increment.mjs` reads the counter, prepares the instruction with
`prepareAuthorization`, checks that the key directory holds the account's
registered key (otherwise it signs nothing), signs with `pq-verify/signer` and
prints the payload. It spends one one-time leaf. The payload expires after 15
minutes (`DEADLINE_MINUTES`, max 60) and contains no secret. Never put the key
directory, its seed or the signer in a browser, environment variable of a deployed
site, or URL.

## Testing against a local Sepolia fork

The live flow was tested end to end on an Anvil fork of Sepolia with a disposable
key, a fresh account and counter, and the real deployed verifier:

```sh
anvil --fork-url <archive Sepolia RPC> --port 8645
# deploy PQAccount(0xbc85BaeD7912ecabc44eb8c2ec1b66a61b1A4Ac4, <fresh key>, 0) and ProtectedCounter(account)
VITE_SEPOLIA_RPC_URL=http://127.0.0.1:8645 VITE_ACCOUNT_ADDRESS=<account> VITE_COUNTER_ADDRESS=<counter> npm run build
PQ_ACCOUNT=<account> PQ_COUNTER=<counter> SEPOLIA_RPC_URL=http://127.0.0.1:8645 \
  PQ_LMS_BIN=... PQ_LMS_KEY_DIR=<fresh key> npm run sign-increment > authorization.json
```

The `VITE_*_ADDRESS` overrides exist only for this kind of local testing; a
production build should use the defaults from `evidence/sepolia.json`.

## After `pq-verify` is on npm

Replace the tarball dependency with the registry version and rebuild:

```sh
npm install pq-verify@0.2.0
npm test && npm run build
```
