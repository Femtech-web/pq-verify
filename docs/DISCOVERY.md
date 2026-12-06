# Discovery and technical direction

Research date: 2026-12-06. This note records inspected sources and engineering judgments; it is not an audit or a claim that the remaining integrations have shipped.

## In simple terms

Bedrock already has the part that recognizes an LMS signature. Ethereum needs an account that also asks: is this the right key, is this the exact instruction, and have we already used it? We can reuse the first part and build that small account around a standard verifier interface. A separate Zama example can then require the same authorization before changing encrypted state.

## Existing local work

Inspected Bedrock at `/Users/mac/work/web3/qorechain/bedrock`, commit `69ea4b2e1044322dc72c3c702e29fcea08f30b97`. Its MIT license is attributed to Femtech-web. The relevant source is `contracts/evm/src/verify/{LMS,HSS,LMSVerifier,VerifyStatus}.sol`, its interface is `contracts/evm/src/interfaces/IERC7913SignatureVerifier.sol`, and signer code is in `signer/`. The signer pins Trail of Bits `lms-go` at `d2f2806cebf9` through its Go module.

The LMS libraries use Ethereum's SHA-256 precompile rather than a QoreChain extension. They parse RFC 8554 SHA-256/M32 LMS type identifiers 5–9 (heights 5, 10, 15, 20, 25), LM-OTS identifiers 1–4 (widths 1, 2, 4, 8), and HSS up to eight levels. This describes the inspected code's parser; passing parameter-specific tests in this repository determine the implemented support claims. The development signer should initially retain H10/W4: 1,024 leaves, 56-byte public key and 2,508-byte plain LMS signature. HSS has different framing. Bedrock's QoreChain-native ML-DSA precompile adapter does **not** become a working Ethereum verifier by copying it.

Bedrock's state-management document explicitly discloses software limits: whole-directory rollback and cloned independent signers can reuse leaves. Its existing gas numbers are QoreChain measurements and are not fresh Sepolia results. Reproduce them under this project's compiler and EVM settings before comparison. Bedrock's recovery/budget architecture is not needed for a minimal general Ethereum account. Existing repositories remain unchanged.

## Rand's request and the Zama roadmap

The exact December 3 request was visible in search-indexed social mirrors, but an authenticated original post URL was not obtained in this research pass. Treat its wording/date as user-provided context rather than independently authenticated primary evidence. No primary specification of a required algorithm, interface, gas budget, audit scope, or funding process was established. Do not claim to have fulfilled an audited-library request through local tests or a testnet deployment.

Zama's [primary roadmap](https://www.zama.org/post/zama-post-quantum-roadmap) describes its confidentiality basis in LWE/GLWE, names **ML-KEM and ML-DSA** as NIST standards from the same broad lattice family, and targets Q1-2027 changes to components it controls. It discusses post-quantum coprocessor attestations without selecting their exact signature algorithm. It treats host-chain signatures as an external dependency. ML-KEM is key establishment, not signature verification: adding it to an ERC-7913 signature library would be a category error. Adding an experimental FIPS 204 ML-DSA verifier is meaningful, provided actual source, vectors and costs are established. The roadmap's claims about Zama's confidentiality do not establish the security of our authorization code.

## Standards and verifier boundary

[RFC 8554](https://www.rfc-editor.org/info/rfc8554/) specifies LMS/HSS encodings and verification. [RFC 9858](https://www.rfc-editor.org/info/rfc9858/) adds alternative hash parameter sets; the initial M32-only port does not implement those extensions. [NIST SP 800-208](https://csrc.nist.gov/pubs/sp/800/208/final) covers approved stateful hash signatures and operational requirements. A software test signer must not claim compliance with its hardware requirements. [RFC 10033](https://www.rfc-editor.org/info/rfc10033/) adds current operational guidance on state, backups and cloning: onchain replay protection does not recover secrecy lost by signing two messages with one one-time key.

[FIPS 204](https://csrc.nist.gov/pubs/fips/204/final) defines ML-DSA; [FIPS 205](https://csrc.nist.gov/pubs/fips/205/final) defines SLH-DSA. A Keccak substitution or custom signature budget is not automatically the standardized algorithm. Future XMSS integration needs its own RFC 8391 encoding, vectors and state analysis.

[ERC-7913](https://eips.ethereum.org/EIPS/eip-7913) requires `verify(bytes key, bytes32 hash, bytes signature)` and success `0x024ad318`; invalid input may return `0xffffffff` or revert. A caller must fail closed. The key must not be empty. The 32-byte digest is the message and may be hashed again by the signature standard. The [OpenZeppelin v5.4 interface](https://github.com/OpenZeppelin/openzeppelin-contracts/blob/v5.4.0/contracts/interfaces/IERC7913.sol) and [SignatureChecker](https://github.com/OpenZeppelin/openzeppelin-contracts/blob/v5.4.0/contracts/utils/cryptography/SignatureChecker.sol) establish the same conventions. Its [SignerERC7913](https://github.com/OpenZeppelin/openzeppelin-contracts/blob/v5.4.0/contracts/utils/cryptography/signers/SignerERC7913.sol) uses `verifier || key`.

The account stores the authorized verifier/key commitment; it must not take an attacker-supplied verifier as authority. A signed digest binds chain, account, nonce, deadline, target, value and calldata. A key/verifier change requires an instruction authorized under the current key and must invalidate old authorizations. Future signature families replace the adapter, not account authorization rules. ERC-1271 is [contract signature validation](https://eips.ethereum.org/EIPS/eip-1271), not an automatic need for this reference account. OpenZeppelin already provides [generalized account signers](https://docs.openzeppelin.com/contracts/5.x/accounts); the reusable contribution is an additional verifier with evidence, not inventing a new interface.

## Strong existing implementations

| Source | What is established by its primary repository | Relevance and comparison limits |
| --- | --- | --- |
| [Philogy/stupidly-simple-pq-signatures-solidity](https://github.com/Philogy/stupidly-simple-pq-signatures-solidity) | MIT; minimal Lamport-style construction structurally FORS with 32 trees of height 8; one-time signing with next-key rotation; Safe integration and CLI. README reports approximately 391k gas for Safe approval plus rotation on Prague. | Essential simplicity/account baseline. It is not RFC 8554 LMS. Compare both bare verification and equivalent account actions; do not compare its complete approval cost against our bare verifier. Its state caution remains relevant. |
| [fireblocks-labs/evm-ml-dsa-verifier](https://github.com/fireblocks-labs/evm-ml-dsa-verifier) | Experimental, explicitly unaudited ML-DSA-44 implementation. README reports 1,226,311 internal verification gas, a shared Keccak helper, and a prepared 20,545-byte public-key code blob costing about 4.11M gas to publish. | Strong FIPS 204 candidate for a separately attributed adapter. Prepared-key publishing and helper costs are part of total ownership cost. These are upstream claims until reproduced locally; review license/source revision before vendoring. |
| [itzmeanjan/veripq](https://github.com/itzmeanjan/veripq) | Experimental unaudited ML-DSA-65 plus nonstandard XOF variants. README reports about 15.4M verification gas for the standard variant using a 2,793-byte message and 183-byte context. | Different parameters and workload from ML-DSA-44; not a fair direct speed ratio. Distinguish standard SHAKE from TurboSHAKE/Keccak substitutions. |
| [Siemingfong/pq-iot-auth](https://github.com/Siemingfong/pq-iot-auth) and its [primary paper](https://arxiv.org/abs/2611.08108) | Existing LMS/HSS SHA-256 and SHA-256/192 Solidity research with full-transaction Ethereum cost analysis. | We cannot claim the first standardized Solidity LMS/HSS implementation. Its batching application differs from this account authorization integration. Source-level reproduction remains work. |
| [nconsigny/SPHINCS-](https://github.com/nconsigny/SPHINCs-) | Explicitly unaudited research prototypes with EVM-oriented SPHINCS variants and a separate FIPS 205 external verifier source. | Stateless alternatives reduce signing-state risk; distinguish exact standardized parameters from modified hash functions and reduced signing budgets. No production security claim follows from the README. |
| [ruslan-ilesik/poqeth](https://github.com/ruslan-ilesik/poqeth) | Research implementations of W-OTS, XMSS, SPHINCS+ and MAYO; includes optimistic naysayer approaches. | Relevant XMSS/stateless benchmarks. Optimistic verification adds watcher/availability assumptions and cannot be presented as equivalent immediate onchain verification. |

The [Safe module architecture](https://docs.safe.global/advanced/smart-account-modules) already permits custom execution logic. A module is security-critical and does not automatically preserve every Safe policy. A future Safe integration requires its own owner/module threat model and integration tests.

Remote repository HEAD hashes were not obtained in this pass: terminal network resolution was sandbox-blocked, and the escalation attempt was interrupted. The links above identify discovery sources rather than locked build dependencies. Every source actually vendored must receive an exact revision and license notice in `THIRD_PARTY.md`.

## Smallest meaningful Zama composition

Read-only inspection found FHEVM 0.11.1 examples in `zama/evaluation/confidential-allowance` and the active `zama/blackops` project. Both use `FHE.fromExternal`, `FHE.allowThis` and explicit viewer permissions. Do not modify the gaming project. A separate confidential accumulator or allowance operation is sufficient: the account authorizes an exact call that changes encrypted state in an isolated target.

The [input guide](https://docs.zama.org/protocol/solidity-guides/smart-contract/inputs) requires validated ciphertext inputs. The [ACL guide](https://docs.zama.org/protocol/solidity-guides/smart-contract/acl) distinguishes persistent, transient and public decryption permissions. Derive encrypted-input caller binding from the actual FHEVM package: the confidential target sees the smart account as `msg.sender`, not the outer relayer. Bind inputs to that context, retain target computation permission, and grant decryption only to an expressly authorized viewer. A signed ciphertext handle does not replace its input proof. Do not make values publicly decryptable merely to produce evidence. Prove mock behavior separately from live confidentiality guarantees.

## Evidence and proof plan

1. Run RFC vectors plus independently generated cases against the verifier; mutate message, key, index, types, lengths and trailing bytes. Cover every claimed parameter set, not just the demo set.
2. Test the account with real signatures: accepted action, wrong signer/account/chain, modified target/value/calldata, deadline, replay, failed target call, verifier replacement, key rotation and reentrancy.
3. Challenge the signer with concurrent processes, reserve-before-sign crashes, rollback of individual files, whole-directory rollback, duplicate copies and exhaustion. Document residual software limits instead of asserting they are solved.
4. Run a separate examiner against raw inputs and, when available, RPC receipts/state. Independent implementation comparisons and a separate AI reviewer are evidence, not a professional audit.
5. Measure gas and bytes for bare verification and full account actions separately. Include deployment, public-key preparation, signing, rotation and failure paths. Use identical compiler, optimizer and fork. Account for [EIP-7623's calldata floor](https://eips.ethereum.org/EIPS/eip-7623) in transaction totals; execution-only probes are insufficient.
6. A credible first public milestone is a real Sepolia protected state change with reproducible negative checks and honest audit status. Until transaction receipts exist, describe only the locally proven milestone. Zama and ML-DSA extensions must retain their actual tested/pending status.

The contribution is careful packaging of standardized verification, scoped authorization, signer operations and reproducible evidence. No first-of-kind claim or professional audit claim is established.
