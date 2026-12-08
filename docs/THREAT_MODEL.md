# Threat model

PQ-Verify is experimental and unaudited. This document states what each component
is meant to enforce, what it assumes and what it leaves to you.

## Cryptographic validity is not authorization

The verifiers establish one fact: *this public key signed these 32 bytes.* They
do not know whether the key is one your application trusts, whether the bytes
describe a current action, or whether the signature was already used. A
cryptographically valid signature from the wrong key, for the wrong chain, or for
an old instruction must grant nothing. Those checks belong to the application.

## Adversary

We assume an attacker can:

- relay, delay, reorder, censor or front-run any public instruction;
- submit modified calldata, targets, values, deadlines or nonces;
- submit malformed, truncated, extended or random keys and signatures;
- replay accepted instructions, on the same or another chain or account;
- call targets and account functions directly;
- force expensive invalid-signature checks at the relayer's or caller's cost.

We assume the attacker does **not** control the owner's private LMS seed and its
signing state, the verifier contract chosen by the owner, or the owner's machine.

## What each layer enforces

| Layer | Enforces | Does not enforce |
| --- | --- | --- |
| `LMS` / `HSS` libraries | RFC 8554 verification: exact lengths and types, leaf index range, Winternitz chains, checksum, Merkle path, HSS child-key binding | Anything about leaf reuse, trust, replay or expiry |
| ERC-7913 adapters | Exact 32-byte message (no prefix), canonical key formats, magic value only on success | State of any kind; they can be called by anyone with any key |
| `PQAccount` (reference) | Stored verifier and key; EIP-712 binding of chain, account, target, value, calldata, nonce, deadline, signer and epoch; sequential nonce; per-call value ceiling; reentrancy guard; rotation only through a signed self-call | Safety of the target call; strength of a verifier the owner installs; ERC-4337/1271; recovery if the key is lost |
| SDK | Exact digest encoding; one-block state snapshot; refusing stale nonce/signer instead of silently re-signing; owner-approved verifier list and new-key proof before rotation | Anything a caller bypasses: the contract does not require the SDK |
| `pq-lms` signer | One process per key directory (file lock); closed handles cannot sign; leaf reserved and fsynced before signing; signature journaled (never overwritten) before release; a corrupt or conflicting journal stops signing | Copies, backups or rollbacks of the directory; a hostile filesystem; hardware-grade key protection |
| Relayer | Nothing; it is untrusted | — |

## Assumptions

- **Hash functions.** LMS/HSS security relies on SHA-256 (second-preimage and
  related properties per RFC 8554). Authorization binding relies on Keccak-256 via
  EIP-712. These are standard assumptions, not proven here.
- **One-time leaves.** An LMS leaf must sign one message only. Two signatures from
  one leaf can allow forgeries. Revealing a second signature offchain is enough;
  it need not be mined.
- **Ethereum itself.** Consensus, the SHA-256 precompile, the Solidity compiler
  and the RPC you read from are trusted. Transactions are still ECDSA-signed by
  the relayer, so the relayer's own account is not post-quantum.
- **Owner decisions.** The owner chooses the verifier, key and targets. A signed
  instruction to a malicious target is executed as signed.

## Known limits and risks

- **Leaf reuse from copied state.** Cloning or restoring a signer directory, or
  running the same seed on two machines, can reuse leaves. Two tests in
  `signer/internal/keystore` reproduce this deliberately. Only hardware or an
  external monotonic counter can fix it.
- **Retry after failure.** If a target call fails, the whole transaction reverts
  and the nonce is not consumed, so the signed instruction remains valid until its
  deadline. Use short deadlines.
- **Gas griefing by relayers (fixed in 0.2.0).** In 0.1.0 the signed instruction did
  not fix a gas amount, so a relayer could starve a target that catches its own
  failures while the nonce was still used (independent review, 2026-12-07). Since
  0.2.0 the signature covers `callGas`, and `PQAccount` reverts with `InsufficientGas()`
  unless the target is guaranteed all of it after the 63/64 rule; the instruction then
  stays unused. `test/GasGriefing.t.sol` sweeps relayer gas limits against the fixed
  account (0 starved calls) and against an exact copy of the 0.1.0 account (starved),
  and the OpenZeppelin example shows the same starvation under `ERC2771Forwarder`'s
  post-call check. Residual risk: if the signed `callGas` is itself too low, the call
  fails honestly and reverts; measure it with `estimateCallGas` on the target chain.
- **Unsafe rotation.** Rotating to a wrong key, the wrong verifier type or a
  malicious verifier can lock or compromise the account. The SDK checks this; the
  contract cannot.
- **Verifier choice is permanent until rotated.** `PQAccount` only checks that the
  verifier has code when it is set. Use immutable, reviewed verifier deployments;
  a verifier that later reverts or returns garbage makes every call revert, which
  locks the account. An EIP-7702-delegated account also has code and passes this
  check, but its ECDSA key can re-point it to any contract, including one that
  accepts every signature. Never use such an address as a verifier.
- **Expensive rejection.** A canonical-looking invalid W8 signature was found that
  costs more to reject than a valid one (about 1.66M gas). HSS rejects a bad final
  level only after verifying earlier levels. Set gas budgets.
- **Coverage.** Complete-tree vectors exist only for H5 and H10; H15–H25 use sparse
  paths. Not every HSS parameter combination is tested. See
  [ALGORITHMS.md](ALGORITHMS.md).
- **Static analysis and AI review are not audits.** Reviewed Slither findings
  remain listed in [STATIC_ANALYSIS.md](STATIC_ANALYSIS.md); review records are in
  [reviews/](reviews/README.md).

## Out of scope

- Zama's FHE, input proofs, KMS and decryption. The Zama example only shows an LMS
  authorization gating who may call an FHE contract.
- ML-DSA-44 security, beyond what [MLDSA.md](MLDSA.md) states. Its trusted
  registration is mandatory.
- Production custody, NIST SP 800-208 module requirements and FIPS validation.
- The website playground's browser signer, factory and sponsored relay, beyond what
  [PLAYGROUND.md](PLAYGROUND.md) states. They are testnet demo components.
