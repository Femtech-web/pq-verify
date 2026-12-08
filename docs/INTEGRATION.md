# Integration guide

PQ-Verify is experimental and unaudited. Use testnets. This guide covers the
Solidity verifier, the TypeScript SDK and the development signer, and lists the
mistakes that matter most.

## Install

```sh
npm install pq-verify viem       # SDK, CLI and Solidity sources
```

- ESM only, Node.js 22 or later. `viem` `^2.25.0` is a peer dependency.
- TypeScript must use `moduleResolution` `node16`, `nodenext` or `bundler` to resolve
  the subpaths.
- `pq-verify` (root), `pq-verify/authorization` and `pq-verify/migration` are
  platform-neutral and safe to bundle for browsers.
- `pq-verify/signer` and `pq-verify/submission` use `node:child_process` and
  `node:fs`. Never import them in browser code, and never put signing keys in a
  browser.

Solidity with Foundry (`solc` 0.8.28+, EVM `cancun`+ because `LMS.sol` uses `MCOPY`):

```toml
[profile.default]
solc_version = "0.8.28"
evm_version = "cancun"
libs = ["node_modules"]
remappings = ["pq-verify/=node_modules/pq-verify/"]
```

```solidity
import {IERC7913SignatureVerifier} from "pq-verify/contracts/interfaces/IERC7913SignatureVerifier.sol";
import {ERC7913LMSVerifier} from "pq-verify/contracts/adapters/ERC7913LMSVerifier.sol";
```

Once the repository and its `v0.1.0` tag are public, you can instead run
`forge install Femtech-web/pq-verify@v0.1.0` and remap `pq-verify/` to
`lib/pq-verify/`. The supported contracts are identical either way; the git checkout
also contains `contracts/experimental/`, which the npm package leaves out.

To reproduce the deployed Sepolia bytecode exactly, compile with
`optimizer = true`, `optimizer_runs = 10000`, `bytecode_hash = "none"` and
`cbor_metadata = false`, as in this repository's `foundry.toml`.

## Option A: call the verifier from your own contract

Deploy `ERC7913LMSVerifier` once (or reuse a reviewed deployment). It holds no
state, so any number of applications and keys can share it.

```solidity
contract MyApp {
    IERC7913SignatureVerifier public immutable verifier; // set by you, not by callers
    bytes public key;                                    // 56-byte LMS public key
    uint256 public nonce;

    function act(uint256 arg, uint256 deadline, bytes calldata signature) external {
        require(block.timestamp <= deadline, "expired");
        bytes32 digest = _hashTypedData(arg, nonce, deadline); // EIP-712, binds chain + this contract
        // 1M gas covers H10/W4 keys; W8 keys need about 1.7M.
        try verifier.verify{gas: 1_000_000}(key, digest, signature) returns (bytes4 r) {
            require(r == IERC7913SignatureVerifier.verify.selector, "bad signature");
        } catch {
            revert("bad signature");
        }
        nonce++;
        // ... perform the action
    }
}
```

`examples/standalone/contracts/ApprovalJournal.sol` is a complete, tested
version.

### Checklist

- **Trust the key and the verifier, not the caller.** Both must come from your
  own storage or immutable configuration. A valid signature from a key the caller
  supplied proves nothing.
- **Bind everything into the digest.** Use an EIP-712 domain with `chainId` and
  your contract address, and include the exact action, a nonce and a deadline.
  Without them, a signature can be replayed on another chain, another contract or
  later.
- **Compare against the exact magic value** `0x024ad318`. Treat any other value,
  a revert or empty return data as failure. ERC-1271's `0x1626ba7e` is a different
  standard.
- **Budget gas.** Verification cost depends on the parameter set: about 200k for
  H10/W4, up to about 1.6M for W8, and more for multi-level HSS. Invalid
  signatures can cost as much as valid ones to reject, so a malicious relayer can
  make you pay for full verification.
- **Sign the 32 digest bytes directly.** The adapters do not add an Ethereum
  `personal_sign` prefix, and signers must not either.
- **Match the key format.** `ERC7913LMSVerifier` takes 56-byte LMS keys;
  `ERC7913HSSVerifier` takes 60-byte HSS keys (`u32 levels || LMS key`). A key
  registered with the wrong verifier never verifies, which can lock an account.
- **Use an immutable verifier contract.** An EIP-7702-delegated account has code but
  can be re-pointed by its ECDSA key; never configure one as a verifier.
- **Choose the parameter set deliberately.** The verifier accepts all 20 LMS
  pairs, but only H10/W4 has a signer here and live transactions. Restrict
  accepted types in your registration flow if you need to.

## Option B: use the reference `PQAccount`

`PQAccount` stores one verifier and key and executes calls whose EIP-712 digest
(chain, account, target, value, calldata hash, nonce, deadline, signer hash,
signer epoch) was signed. Anyone may relay. It does **not** implement ERC-4337 or
ERC-1271.

Deploy it with a verifier, your public key and a per-call ETH ceiling (`maxValue`),
then deploy targets that trust the account. For example, with Foundry from a project
that installed the package:

```sh
KEY=$(./pq-lms pubkey --dir .secrets/lms | jq -r .publicKey)
VERIFIER=0xbc85BaeD7912ecabc44eb8c2ec1b66a61b1A4Ac4   # Sepolia; or deploy ERC7913LMSVerifier yourself
forge create node_modules/pq-verify/contracts/accounts/PQAccount.sol:PQAccount \
  --rpc-url "$RPC_URL" --account deployer --broadcast --constructor-args "$VERIFIER" "$KEY" 0
forge create node_modules/pq-verify/contracts/examples/ProtectedCounter.sol:ProtectedCounter \
  --rpc-url "$RPC_URL" --account deployer --broadcast --constructor-args <account address>
```

The counter takes the account's address, so deploy the account first.

```ts
import { createPublicClient, http } from 'viem';
import { sepolia } from 'viem/chains';
import { prepareAuthorization, authorizationDigest, assertAuthorizationCurrent, estimateCallGas } from 'pq-verify';
import { signDigest } from 'pq-verify/signer';

const client = createPublicClient({ chain: sepolia, transport: http(rpcUrl) });
const callGas = await estimateCallGas(client, account, { target, value: 0n, data });
const authorization = await prepareAuthorization(client, account, { target, value: 0n, data, callGas, deadline });
const signature = signDigest('./pq-lms', './.secrets/lms', authorizationDigest(authorization));
await assertAuthorizationCurrent(client, authorization); // before relaying
// relayer: account.execute(target, value, data, callGas, authorization.nonce, deadline, signature)
```

- **`callGas` is signed.** It is the gas the target call is guaranteed to receive;
  `PQAccount` reverts with `InsufficientGas()` rather than call with less, so a relayer
  cannot starve the call. Measure it with `estimateCallGas` on the chain you use: gas
  prices for new state differ between chains (a first storage write costs about
  22,000 gas under Cancun and about 105,000 on Sepolia in December 2026). Too little
  makes the call fail and revert; it never succeeds partially.
- `prepareAuthorization` reads the verifier, key, nonce, epoch and `maxValue` at
  one block and rejects a wrong chain, an expired deadline or a value above the
  ceiling. Quantities are `bigint`; hex must be whole bytes. If your client has no
  `chain` configured, pass `{ expectedChainId }` as the fourth argument.
- `assertAuthorizationCurrent` fails if the nonce or signer changed. It never
  silently updates fields, because that would be a different instruction that
  needs a new signature and a new leaf.
- `verifyOnchain` returns `true` only for the exact magic value. RPC errors
  throw; they are not treated as "invalid".
- Rotation: [MIGRATION.md](MIGRATION.md). Relay outbox: [SUBMISSION.md](SUBMISSION.md).

### Recompute a digest from the command line

`npx pq-verify digest authorization.json` prints the digest an instruction must be
signed over. The file holds the `Authorization` fields; numbers may be JSON numbers or
decimal strings:

```json
{
  "chainId": 11155111,
  "account": "0xe5Fd877b8004e4dBb970Aab4eea04d7df0365470",
  "verifier": "0xbc85BaeD7912ecabc44eb8c2ec1b66a61b1A4Ac4",
  "publicKey": "0x00000006000000033…",
  "signerEpoch": "1",
  "target": "0x92005bB6a758fE95a3BcE6aA80336bc3139b9515",
  "value": "0",
  "data": "0x3fb5c1cb…",
  "nonce": "2",
  "deadline": "1796576496"
}
```

## The development signer

```sh
go build -C node_modules/pq-verify/signer -o "$PWD/pq-lms" ./cmd/pq-lms
./pq-lms keygen --dir .secrets/lms    # prints the public key, never the seed
./pq-lms status --dir .secrets/lms
```

Requires Go 1.24+ and a local Unix filesystem with working `flock` and `fsync`.
Build into your project as shown, never into `node_modules` (a reinstall deletes it),
and add `.secrets/` and the binary to `.gitignore`.

- It creates **H10/W4** keys only: 1,024 leaves, the last 8 reserved for
  `--rotation` signing.
- **Never copy, sync, restore or share a key directory.** Two copies can sign
  different messages with the same leaf, which can let an attacker forge
  signatures. Account nonces cannot detect this.
- Signing the same digest again returns the saved signature. Any change (new
  deadline, nonce or calldata) uses a new leaf, even if the earlier transaction
  never landed.
- When ordinary leaves run out, signing stops. Rotate before that happens.
- It is a development tool: plaintext seed file (mode 0600), no hardware
  protection. See [SIGNER_OPERATIONS.md](SIGNER_OPERATIONS.md).

## Things this does not cover

- **ERC-4337.** Untested. Bundler validation rules (ERC-7562) limit validation gas
  and memory; large LMS signatures and multi-hundred-thousand-gas verification
  may not fit. The OpenZeppelin example disables the UserOperation path.
- **ERC-1271 / Safe.** Not implemented.
- **Post-quantum transactions.** The relayer's Ethereum transaction is still
  ECDSA-signed. Only the application-level check is post-quantum.
- **Key recovery.** If the only signer is lost or exhausted, `PQAccount` has no
  recovery path.
- **ML-DSA.** Not in the npm package. See [MLDSA.md](MLDSA.md).
