# Integrating the packed library

The optional seed-registered ML-DSA-44 profile is described in MLDSA.md. Its
per-key constructor cannot validate prepared-key math by itself. Use the bundled
`algorithms/mldsa44/registration.py` and `scripts/mldsa-key.py` through the pinned
isolated Python references, then review exact helper/core/blob code before
installing an adapter. The normal path requires a retained private KeyGen seed;
bare raw-key import is unsupported. Keep that seed offchain and out of the
examiner. This profile is developmental, not hardened custody.

This package is experimental and unaudited. The default SDK entry is for Node 22+; `pq-verify/authorization` is a read-only, browser-compatible entry without filesystem or process imports. Private signing belongs in the development CLI or a separately reviewed custody system, never browser storage.

## Install the actual artifact

The repository currently has no approved registry publication. A maintainer creates a local release candidate with `npm pack`; its prepack step builds JavaScript and declarations. Install the resulting archive in a separate project:

```sh
npm install /absolute/path/to/pq-verify-0.1.0.tgz
```

You should not need the maintainer's `src/`, `out/`, tests, private directories or Zama dependencies. The archive deliberately contains compiled SDK/declarations, production Solidity sources, Go development signer sources, documentation and licenses. `private: true` guards against accidental publication; it does not prevent local packing/installation.

The contracts require Solidity 0.8.28+ and Cancun-compatible execution with Ethereum's SHA-256 precompile. For a Foundry consumer, add the installed package mapping to your own configuration:

```toml
[profile.default]
solc_version = "0.8.28"
evm_version = "cancun"
libs = ["node_modules"]
remappings = ["pq-verify/=node_modules/pq-verify/"]
```

```solidity
import {ERC7913LMSVerifier} from "pq-verify/contracts/adapters/ERC7913LMSVerifier.sol";
import {IERC7913SignatureVerifier} from "pq-verify/contracts/interfaces/IERC7913SignatureVerifier.sol";
```

Compile these sources in your own project. The library ships no environment-specific deployment artifacts.

## Provision a development signer

Go 1.24+ and a Unix filesystem with reliable locking/fsync are required. From your application directory, build the shipped CLI source into your own output directory:

```sh
mkdir -p .bin
(cd node_modules/pq-verify/signer && go build -o ../../../.bin/pq-lms ./cmd/pq-lms)
.bin/pq-lms keygen --dir .secrets/lms
.bin/pq-lms status --dir .secrets/lms
```

Ignore `.secrets/` and `.bin/` in version control. Never copy a live LMS seed/state directory to another signer. The CLI generates H10/W4 only; `status` distinguishes ordinary signing capacity from the final eight rotation leaves. Software signing does not satisfy NIST production hardware requirements. See SIGNER_OPERATIONS.md for crashes, corruption, backups and device movement.

## Standalone verifier: your application owns its policy

Deploy `ERC7913LMSVerifier` once and configure its address plus the trusted 56-byte public key in your application. An ERC-7913 verifier checks cryptographic validity; it does not store which key your application trusts, spend limits, deadlines or used nonces.

```solidity
// trustedVerifier and trustedKey come from your approved configuration,
// not from the relayer's request. digest must bind your complete action.
bytes4 magic = IERC7913SignatureVerifier(trustedVerifier).verify{gas: verificationBudget}(
    trustedKey, digest, signature
);
require(magic == 0x024ad318, "invalid authorization");
```

Handle a reverted verification as failure too. Choose a budget for the actual approved parameters and fork: late-invalid W8 or multilevel HSS inputs can be expensive. Do not treat any nonzero magic as success. `0x1626ba7e` is ERC-1271's value, not ERC-7913's. The adapters sign the exact 32 digest bytes as the scheme message, without `personal_sign` prefixing.

For an independent application, construct its own domain-separated digest using established EIP-712 tooling and enforce its trusted key, chain/application, exact action, nonce and deadline onchain. Use a vetted application design; the verifier cannot infer those rules. A valid signature from an attacker-selected key grants no authority. Your application need not import PQAccount or anything from the Zama example.

## Optional reference account helpers

The SDK's account helpers target the documented PQAccount ABI. They are not a claim of ERC-4337 or ERC-1271 integration.

```ts
import { createPublicClient, http } from 'viem';
import { sepolia } from 'viem/chains';
import { prepareAuthorization, authorizationDigest } from 'pq-verify/authorization';
import { signDigest } from 'pq-verify/signer';

const client = createPublicClient({ chain: sepolia, transport: http(rpcUrl) });
const authorization = await prepareAuthorization(client, account, {
  target, value: 0n, data: encodedTargetCall, deadline,
});
const digest = authorizationDigest(authorization);
const signature = signDigest('./.bin/pq-lms', './.secrets/lms', digest);
```

Here `account`/`target` are your deployed addresses, `encodedTargetCall` is exact ABI calldata, and `deadline` is a bigint Unix timestamp chosen by your application. The configured chain is checked against the RPC. If the client has no chain configuration, explicitly supply `{expectedChainId}` as the fourth preparation argument. Quantities must be bounded uint256 bigints and byte strings must have complete hex bytes.

Preparation reads one block snapshot. Before submitting, `assertAuthorizationCurrent(client, authorization)` detects changed nonce, signer epoch/key, chain, expired deadline or value-policy mismatch. It never silently changes those fields: doing so would create a new instruction. `verifyOnchain` returns true only for exact ERC-7913 magic; transport/ABI failures throw instead of becoming cryptographic verdicts.

`pq-verify/submission` provides an optional immutable local outbox for pre-signed relayer transactions. It preserves bytes before broadcast and distinguishes pending, mined, uncertain and review-required states. See SUBMISSION.md. The outbox does not sign LMS messages, reset leaves, choose replacement fees or prove application state from a receipt alone.

Use `pq-verify/migration` to prepare an owner-policy-checked destination and acceptance proof before signing a rotation with the current key. See MIGRATION.md. Raw account calls remain possible; these SDK checks do not add an onchain verifier registry or rescue a compromised owner.

## Decide whether this fits

The verified development profile is H10/W4. Parser support has wider but incomplete vector coverage; see PERFORMANCE.md. Stateful custody, hardware requirements, recovery authority, framework validation limits, professional audit and host-chain assumptions are adoption decisions, not hidden guarantees. A software-only account with its sole signer lost or exhausted has no automatic recovery bypass.

## Installed ML-DSA development prerequisites

The package includes the isolated core source/helper, preparation/registration
modules, dependency pins and development CLI. In an adopting project:

```sh
python3 -m venv .cache/pq-mldsa
.cache/pq-mldsa/bin/python -m pip install -r node_modules/pq-verify/algorithms/mldsa44/requirements.txt
forge build --root node_modules/pq-verify/algorithms/mldsa44 --skip test
# After provisioning a durable private parent directory, use the exact package CLI:
.cache/pq-mldsa/bin/python node_modules/pq-verify/scripts/mldsa-key.py provision --dir PRIVATE_PARENT/NEW_KEY
```

Public output contains the validated raw key and prepared bytes, never the seed.
Deploy only those bytes with exact helper/core/runtime checks as demonstrated in
the research checkout's mldsa-demo.ts. The private seed-bound registration must
complete before an owner approves an adapter. The constructor alone cannot
establish it. Full acceptance tests/vector regeneration require the research
checkout; they are not silently assumed available in the npm runtime package.
