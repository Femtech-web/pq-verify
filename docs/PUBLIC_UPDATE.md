# December 7 engineering update — draft, not published

We built an experimental reusable verifier that lets Ethereum applications recognize RFC 8554 LMS/HSS signatures. A small account then checks the exact instruction, destination, chain, deadline and nonce before acting.

The first live Sepolia proof is a standardized LMS signature changing a protected counter from 0 to 42 through a separate relayer. [Successful action](https://sepolia.etherscan.io/tx/0xea8e2881e026bc6721df0add54ffba4723273d7097c337f0f38a717d2a9cdde5): 472,002 gas. [Replaying it produced a real reverted receipt](https://sepolia.etherscan.io/tx/0x4b72ca87f98f444d5ac4befb3bfd612a0f51ee35fa5e6241bc7359c36a3ecfbf). A separate examiner passes 48 checks against the signature, receipt, historical state and deployed code.

The same verifier and account also authorized an [encrypted counter update in an isolated Zama application](https://sepolia.etherscan.io/tx/0x1f23c7222c72dbe373b05bf066a08ebb133a15bc96807042a93a70b25378b71d): 973,061 gas. The selected viewer decrypted the disposable demo result as 7; the relayer was denied. The public examiner passes 100 checks covering authorization, ciphertext state, permissions, disabled public decryption, exact constructor/runtime and refusal cases. It cannot independently derive private plaintext or establish the security of Zama's underlying cryptography.

The H10/W4 LMS signature is 2,508 bytes with a 56-byte public key. Our fair bare-verification benchmark uses the same 32 digests and compiler settings for both implementations: Philogy averages 151,211 execution gas; LMS averages 175,858. Philogy is cheaper to verify in this comparison, while its 9,216-byte signatures require more calldata. This is not a comparison of full Safe/account transactions, and local Cancun execution figures are not current Sepolia transaction totals.

The code includes ERC-7913 adapters, a reference account, durable development signing state, typed SDK/CLI, published vectors, adversarial tests, independent cryptographic checking, source diagrams and public transaction evidence. The library suite passes 38 Solidity tests, signer race tests and 1,087 independent cryptographic checks; the isolated Zama suite passes nine mock tests. The main local proof, real key replacement and a subsequent action from the replacement key were reproduced with `make reproduce`.

ML-DSA, named in Zama's roadmap, is being assessed as a second signature family. We pinned and compiled an existing ML-DSA-44 candidate, but its prepared-key registration needs additional validation and tests. It is not advertised as implemented support. ML-KEM is key establishment, outside the purpose of a signature verifier.

This is application-level authorization. The relayer's native Ethereum signature, host-chain dependencies and decryption mechanisms retain their own assumptions. LMS signing state must never reuse a one-time leaf; the software signer cannot prevent full state rollback or cloned seeds and does not meet production hardware requirements.

**No professional audit has been performed.** These results are reproducible engineering evidence, not fulfillment of an audited-library requirement or approval for production funds. Remaining work includes professional review, broader parameter coverage, a validated ML-DSA integration and equivalent full-account/rotation competitor measurements.
