# Standalone example: your own contract, no PQAccount

`ApprovalJournal` is a small third-party contract that uses the PQ-Verify LMS verifier
directly, with its own authorization rules. It shows the minimum an application must
do around a verifier.

## What the contract does

- Stores a trusted verifier address and a 56-byte LMS public key, set once in the
  constructor. Callers can never supply their own.
- Defines its own EIP-712 domain (`FreshApprovalJournal`, chain ID, contract address)
  and action `SetNumber(number, nonce, deadline)`.
- Calls `verify` with a fixed gas budget, treats a revert as failure, and accepts only
  the exact ERC-7913 success value `0x024ad318`.
- Enforces its own sequential nonce and deadline.

It does not import `PQAccount` or anything from the Zama example.

## What the test proves

`consumer.ts` installs `pq-verify` from the packed tarball, as an outside project would,
and on a disposable local chain:

- deploys the verifier and two `ApprovalJournal` instances;
- signs with a fresh key built from the package's Go signer source;
- checks that the SDK's onchain verification and the contract agree;
- executes one valid action;
- sends five invalid ones (wrong key, changed number, other contract's domain, other
  chain's domain, replay). Each is simulated to check the exact revert reason, then
  mined, and the contract state is compared before and after.

## Run it

Requires Node.js 22+, Go 1.24+ and Foundry. From the repository root:

```sh
make verify-standalone        # make pack, then node examples/standalone/reproduce.mjs
```

The runner creates new keys in an ignored `.secrets/` directory and its own Anvil
chain, which it stops afterwards. Its log and results (`reproduce.log`,
`results.local.json`) are ignored by git.
