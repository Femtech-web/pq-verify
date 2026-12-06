# Zama confidential counter example

**Acceptance status:** live Sepolia operation passed. The selected viewer decrypted the result as 7; the relayer received an explicit ACL denial. The [protected encrypted update](https://sepolia.etherscan.io/tx/0x1f23c7222c72dbe373b05bf066a08ebb133a15bc96807042a93a70b25378b71d) used **973,061 gas**. The public examiner passes **100 checks with zero mismatches**, including exact creation/runtime code, historical authorization and state, viewer/relayer ACLs and disabled public decryption. Public checks do not independently establish private plaintext or the protocol's cryptographic security.

The counter is `0x7D55994D9a98C291a09E74316B2d575551836A7F`; deployment used 4,332,352 gas. Nine mock tests and TypeScript checks also pass. A mock result alone is not live FHE evidence.

**What we built**

A separate confidential counter accepts instructions only from our existing
post-quantum account. An authorized instruction adds an encrypted number. One
separate viewer may read the encrypted result; the transaction relayer receives
no decryption permission.

**Like I'm five**

Our special signature opens a locked gate. Behind the gate, Zama adds numbers
inside sealed boxes. The person carrying the instruction can deliver the boxes,
but only the chosen viewer has permission to open the result.

**Why it matters**

This composes application authorization with confidential computation. LMS decides
whether the instruction was authorized. Zama validates encrypted inputs, computes
on ciphertexts and enforces decryption permissions. Adding LMS does not make
Zama's FHE, decryption signatures, relayer, or Ethereum consensus quantum resistant.

**How it connects to previous work**

The example reuses the same Ethereum LMS verifier, `PQAccount`, and Go signer.
It does not fork the cryptographic core. Tests deploy the root Foundry artifacts;
the live script uses the account recorded in `evidence/sepolia.json` and its
existing signer state. No active Zama application is modified.

**Relevant code files**

- `examples/zama/contracts/ConfidentialCounter.sol`: `increment` checks the caller,
  rejects consumed input handles, imports the proof, adds encrypted values, and
  grants the resulting handle to the contract and immutable viewer.
  `encryptedCount` returns a handle, not plaintext; `canDecrypt` queries ACL access.
- `examples/zama/test/ConfidentialCounter.ts`: real LMS signatures through the
  account, encrypted state reuse, proof binding, replay/modification and ACL tests.
- `examples/zama/scripts/live.ts`: bounded live deployment, encrypted input,
  account authorization, receipt collection, exact refusal checks and user decryption.
- `examples/zama/deploy/ConfidentialCounter.ts`: conventional Hardhat deployment
  entry point taking `PQ_ACCOUNT` and `FHE_VIEWER` environment variables.
- `examples/zama/hardhat.config.ts`: isolated Solidity 0.8.27/Cancun build. Root
  account/verifier artifacts remain Solidity 0.8.28/Cancun.

**How we proved it works**

From the repository root, first build the root contracts and Go signer as described
in the main README. Then, with Node 22 LTS:

```sh
cd examples/zama
npm ci --ignore-scripts --no-audit --no-fund
npm test
npm run typecheck
```

The nine mock tests establish: two authorized additions decrypt to 12; direct
relayer calls fail; modified calldata/invalid LMS signatures fail; accepted
instructions cannot replay; a proof for the relayer or another contract fails;
a malformed proof rolls back nonce and input consumption; a repeated ciphertext
fails even under a newly signed nonce; and the viewer decrypts while the relayer
receives an explicit ACL denial naming its address and exact ciphertext handle.
Tests do not count an arbitrary thrown exception as proof of ACL rejection.

Live execution requires the existing Ethereum Sepolia session, dedicated funded
testnet relayer, and the root `.env` variables `SEPOLIA_RPC_URL` and
`SEPOLIA_PRIVATE_KEY`. The live script creates a fresh unfunded viewer locally;
its private key is stored only in ignored private operator state. No API key is
currently required by Zama's Sepolia relayer, but service availability remains an
external dependency. Execute only after the Ethereum and mock gates pass:

```sh
npm run demo:sepolia
```

The script refuses a mock network or wrong chain, uses actual gas estimates plus
a margin, and reserves at most 0.02 testnet ETH across the preceding Ethereum
session and this example. It preserves fee reservations and known transaction
hashes in public evidence across interrupted reruns rather than resetting the
budget. An RPC acknowledgement lost before its transaction hash is persisted
still requires operator inspection; this is a demonstration script, not a
production transaction coordinator. Do not delete evidence to bypass its cap.

The live CLI initializes the FHEVM client with `initializeCLIApi()`, which Hardhat run tasks do not initialize automatically. It normalizes addresses with `ethers.getAddress`: the live Relayer SDK requires checksummed addresses even though the mock accepts ordinary lowercase addresses.

The counter receives the call from `PQAccount`, so encrypted input generation uses
`createEncryptedInput(counterAddress, pqAccountAddress)`. Binding the outer
transaction relayer would be incorrect. The signed calldata covers the encrypted
handle and entire proof. Stored ciphertext is granted with `FHE.allowThis`;
only the viewer receives `FHE.allow`. Neither relayer nor account receives a
viewer decryption grant.

Live refusal records are explicitly **pinned-block `eth_call` simulations**, not
mined rejected transactions. They contain the caller, target, calldata, block,
full observed revert data and expected selector. Duplicate-input refusals also
require the nested `InputAlreadyConsumed` selector inside `ExecutionFailed`.
The source hash, source commit and dirty-tree flag are recorded rather than
presenting an uncommitted implementation as an exact committed snapshot.

The viewer-decryption result requires private viewer authorization. Public
read-only checks can independently establish receipts, code, call scope, nonce,
input consumption and ACL state. A public observer cannot derive the encrypted
plaintext from the handle alone. The SDK's relayer-denial check consults onchain
ACL and refuses unauthorized user decryption; this does not test an adversarial
raw request to the KMS. An independent professional audit remains outstanding.

**What remains**

Live execution, authorized decryption and public receipt/ACL checks passed.
Hardware signing,
production key custody, professional audit and the post-quantum security of Zama's
remaining cryptographic infrastructure are outside this development demonstration.
The encrypted uint64 counter wraps modulo 2^64; it is not a financial balance.
The disposable demonstration value 7 is intentionally published in evidence, so
this run demonstrates encrypted operation and access control, not a secret value
whose confidentiality can be inferred from this public write-up.

## Trust boundaries and implemented call flow

```mermaid
sequenceDiagram
    participant Signer as Local LMS signer
    participant Relayer as Untrusted funded relayer
    participant Account as Existing PQAccount
    participant Counter as ConfidentialCounter
    participant Zama as Zama input verifier / FHE / ACL
    participant Viewer as Separate unfunded viewer
    Signer->>Relayer: LMS signature over exact account authorization
    Relayer->>Account: execute(counter, value=0, calldata, nonce, deadline, signature)
    Account->>Account: Verify stored key/verifier, digest, nonce and deadline
    Account->>Counter: increment(encrypted handle, input proof)
    Counter->>Counter: Check account caller and consume unused input handle
    Counter->>Zama: fromExternal bound to counter and account caller
    Counter->>Zama: Add encrypted uint64 and grant contract + viewer ACL
    Viewer->>Zama: EIP-712 authorized user decryption
    Zama-->>Viewer: Authorized private decryption result
    Relayer->>Zama: Attempt user decryption without ACL
    Zama-->>Relayer: SDK/onchain ACL check refuses
```

The viewer's EIP-712 decryption signature is classical Ethereum authentication.
It is deliberately separate from the LMS signature authorizing the counter action.
The account nonce prevents replay; the local LMS index prevents one-time key reuse;
the counter's consumed-input map prevents ciphertext reuse under another nonce.
These are different state machines with different responsibilities.

## Sources and version choice

The configuration mirrors the official [Zama Hardhat template](https://github.com/zama-ai/fhevm-hardhat-template/blob/main/package.json)
and local `fhevm-agent` skill shape. Dependencies are exact-pinned with a lockfile:
FHEVM Solidity 0.11.1, Hardhat plugin/mock-utils 0.4.2, Relayer SDK 0.4.1,
Hardhat 2.28.6, ethers 6.16.0. The legacy SDK version is chosen to match the
Hardhat plugin, not presented as the newest general Zama SDK.
See the official [encrypted-input guide](https://docs.zama.org/protocol/solidity-guides/smart-contract/inputs),
[bound input test example](https://docs.zama.org/protocol/solidity-guides/getting-started/quick-start-tutorial/test_the_fhevm_contract),
and [current SDK authentication guide](https://github.com/zama-ai/sdk/blob/main/docs/gitbook/src/guides/authentication.md).

## Independently examine the public proof

From the repository root after building both the main contracts and the example:

```sh
python3 examiner/zama.py evidence/zama-sepolia.json --env-file .env --out evidence/zama-sepolia-examined.json
python3 examiner/zama_controls.py
```

Only an RPC URL is needed for the public examiner; it reads no private signing/viewer key. If Python lacks trusted CA configuration, add `--ca-file /etc/ssl/cert.pem` using a valid trusted bundle on your system. TLS verification remains enabled.

The examiner checks the actual constructor bytes and arguments, known immutable values, compiler/source hashes and all runtime bytes. Hardhat normalizes exactly two relative imports in its ZamaConfig entry point; that specific transformation is reconstructed, while every other source byte remains checked. The direct ACL query also requires the result's global public-decryption flag to be false, separately from per-user grants. Four offline controls detect substituted account/viewer, corrupted runtime and changed local source.

The live client records ACL observations at the successful action's exact block and validates the same recorded values. An earlier unpinned snapshot was inconsistent across RPC reads and was corrected; the independent historical query establishes the result. Six live negative cases are pinned simulations, including an explicit nested `InputAlreadyConsumed` error and input-verifier `InvalidSigner(address)` for the alternate caller context.

FHEVM 0.11.1 can accept an empty proof for an already permitted handle or zero. This application still requires the PQ account and one-time input-handle policy; do not claim every possible signed update must contain a fresh nonempty proof. The demonstrated positive action does contain one. See [FHE_REVIEW.md](FHE_REVIEW.md) for independent review and limits.
