# Security policy

## Status

PQ-Verify is **experimental and unaudited**. No professional security audit,
formal verification or production-funds review has taken place. Do not use it to
protect mainnet assets.

What exists instead is engineering evidence: RFC 8554 test vectors, differential
tests against Trail of Bits' `lms-go`, a separately written Python verifier,
fuzzing, mutation controls, static analysis and a small number of real Sepolia
transactions. Several of these checks were written or reviewed by AI agents. That is
useful for finding mistakes; it is not the same as an independent audit. The
evidence and its limits are listed in [docs/EVIDENCE.md](docs/EVIDENCE.md).

## Reporting a vulnerability

Please report suspected vulnerabilities privately through GitHub:
**Security → Report a vulnerability** on
<https://github.com/Femtech-web/pq-verify/security/advisories/new>.
Do not open a public issue for an unfixed vulnerability.

Include the affected component (Solidity verifier, account, SDK or signer), the
commit or package version, and a reproduction if you have one. We aim to
acknowledge reports within seven days. There is no bug bounty.

## Supported versions

Only the latest published `0.x` release receives fixes. `0.x` releases may change
APIs without a deprecation period.

## What not to assume

- **A valid signature is not permission.** The ERC-7913 verifiers only check that
  a key signed 32 bytes. Your application must decide which key and verifier to
  trust, bind the chain and action in the signed digest, and reject replays and
  expired instructions.
- **LMS keys are stateful.** Each one-time leaf may sign only one message. Copying,
  restoring or running a key directory on two machines can reuse a leaf and break
  security. Account nonces do not prevent this. The bundled signer is a
  development tool, not hardware custody (it does not meet NIST SP 800-208's
  module requirements).
- **Sign enough `callGas`.** Since 0.2.0 `PQAccount` signs the gas its target call
  receives and refuses to call with less, so a relayer cannot starve the call. Too
  little signed gas makes the call fail and revert; measure it with
  `estimateCallGas` on the chain you use. 0.1.0 accounts do not have this
  protection.
- **This is application-level post-quantum authorization, not a post-quantum
  Ethereum.** Transactions are still sent by ordinary ECDSA accounts, and Ethereum
  consensus is unchanged.
- **ML-DSA-44 is a research integration.** It is not part of the npm package and
  is only safe with trusted, seed-bound key registration. See
  [docs/MLDSA.md](docs/MLDSA.md).
- **The website playground is demo code.** Its in-browser LMS signer keeps a
  throwaway key in page memory, its factory and sponsored relay exist only for the
  testnet demo, and none of them is in the npm package or meets NIST SP 800-208.
  See [docs/PLAYGROUND.md](docs/PLAYGROUND.md).
- **The Zama example does not make Zama's stack post-quantum.** It shows an LMS
  authorization gating an FHE contract call; FHE, KMS and decryption security are
  Zama's.

The full threat model is in [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md).
