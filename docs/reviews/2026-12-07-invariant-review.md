# Invariant review, 2026-12-07

A separate AI agent, which did not write the code, tried to break the core invariants
at commit `f31a0ba`. It worked read-only on copies of the code and built its own
tests. This is not a professional audit.

| Invariant | Verdict | How it was tested |
| --- | --- | --- |
| LMS/HSS accept only RFC 8554-valid input | Held | 4,867 inputs (291 valid) compared with the reviewer's own Python verifier, itself checked against RFC Appendix F and the 371 `lms-go` cases. All 20 LMS pairs, H5–H25, first and last leaf, messages 0–4,096 bytes, HSS 1–8 levels; bit flips, truncation, extension, type swaps, key/signature swaps, wrong level counts, swapped child keys. Built for prague, cancun and via-IR. A control with inverted expectations failed as it should |
| Scratch memory never corrupts the message | Held | Every valid case re-verified twice with junk-filled memory between the message and the scratch area |
| Verification never reverts except out of gas | Held | 3,000 fuzz runs each for LMS and HSS |
| Adapters return the magic value only for valid signatures | Held | All 32-byte-message cases |
| Replay, cross-chain, cross-account, signer substitution, deadline, `maxValue` | Held | Targeted tests |
| Rotation only through a signed self-call; no reentrancy | Held | Targeted tests |
| Starving the target alone never burns a nonce | Held | 300 gas levels against a strict target: full success or full revert |
| A relayer cannot degrade a signed action | **Broken** | See finding A |
| SDK digest equals the contract digest | Held | 300 random cases and the live Sepolia digest |
| The keystore never releases one leaf for two digests | Held for the CLI; **broken under API misuse** | See finding B |

## Finding A: relayer gas griefing (open)

The signed instruction does not commit to a gas amount. With a target that catches
the failure of an expensive inner call, a relayer chose a gas limit (2,944,000) at
which `execute` succeeded and used the nonce while the inner call ran out of gas; with
15M gas the same instruction did the work. Targets that revert on any failure are
not affected.

**Disposition:** documented as a known issue in `SECURITY.md`, `docs/THREAT_MODEL.md`,
`docs/INTEGRATION.md` and `CHANGELOG.md`. The fix (a signed gas field, a
`gasleft()` check before the call and a gas-limited call, as in Safe's `safeTxGas`)
changes the authorization digest and the contract, so it is deferred to the next
release rather than diverging from the deployed and examined Sepolia contracts.

## Finding B: keystore handle could sign after `Close()` (fixed)

`Close()` released the directory lock but `Sign` still worked. A second handle opened
in the same process could release the same leaf for a different digest, and the second
journal write replaced the first record. The `pq-lms` CLI could not reach this.

**Disposition:** fixed in `7acb69f`. Closed handles return `ErrClosed`; journal records
are created with a hard link and never replaced, and a conflicting record stops all
further signing. The reviewer's own reproduction now fails as intended.

## Note: EIP-7702 delegated accounts as verifiers

`PQAccount` only checks that a verifier has code. An EIP-7702-delegated account has
code, but its ECDSA key can re-point it to a contract that accepts everything. This is
a form of the documented "owner chooses a bad verifier" risk and is now stated
explicitly in the threat model and integration guide.
