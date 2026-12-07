# Contracts

Solidity 0.8.28 or later, EVM `cancun` or later (`LMS.sol` uses `MCOPY`). Verification
also needs the SHA-256 precompile at address `0x02`, which every Ethereum network has
but some other EVM chains may not. Nothing here has had a professional security audit.

| Path | Status | Purpose |
| --- | --- | --- |
| `crypto/LMS.sol` | Library, experimental | RFC 8554 LMS verification (SHA-256, M32/N32, LMS types 5–9, LM-OTS types 1–4) |
| `crypto/HSS.sol` | Library, experimental | RFC 8554 HSS verification over `LMS.sol`, 1–8 levels |
| `crypto/VerifyStatus.sol` | Library | Rejection reasons returned by `LMS`/`HSS` |
| `interfaces/IERC7913SignatureVerifier.sol` | Interface | ERC-7913 `verify(key, hash, signature)` |
| `adapters/ERC7913LMSVerifier.sol` | Reusable verifier, experimental | Stateless ERC-7913 verifier for 56-byte LMS keys |
| `adapters/ERC7913HSSVerifier.sol` | Reusable verifier, experimental | Stateless ERC-7913 verifier for 60-byte HSS keys |
| `accounts/PQAccount.sol` | Reference example | One-signer account showing one tested authorization pattern: EIP-712 scope, nonce, deadline, signer epoch, rotation |
| `examples/ProtectedCounter.sol` | Demo target | A counter that only its configured account may change |
| `experimental/ERC7913MLDSA44Verifier.sol` | Research only, not in the npm package | Per-key ML-DSA-44 adapter that is only safe with trusted, seed-bound registration (see `docs/MLDSA.md`) |

The verifiers answer one question: did this key sign these 32 bytes? They hold no
state, so they cannot see LMS one-time-leaf reuse, replay, expiry or which key your
application trusts. Those are application decisions; `PQAccount` shows one way to
make them. See `docs/INTEGRATION.md`.
