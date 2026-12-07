# OpenZeppelin account integration

**What we built:** An isolated, pinned OpenZeppelin Contracts 5.5.0 example using
real `Account`, `SignerERC7913`, `SignatureChecker`, `ERC7821` and `EIP712` code.

**Like I'm five:** We fitted our lock into an existing door system and used its
own handle to open the door and change the key.

**Why it matters / How it fits:** Interface matching alone is insufficient.
The inherited signer checks genuine PQ signatures through the framework's actual
checker; a signed direct-relay gateway self-calls its actual ERC-7821 executor.
Domain, mode, execution bytes, nonce, deadline, signer hash and epoch are bound.
Signed self-calls rotate within an immutable H10/W4 LMS policy. Counter writes
require the account. PQ-Verify itself acquires no OpenZeppelin/Zama dependency.

The inherited `validateUserOp` path is explicitly disabled. EntryPoint, ERC-4337
canonical mempool, bundler, paymaster and Safe compatibility are not demonstrated.

**Code references:** `examples/openzeppelin/contracts/{OZLMSAccount,FrameworkHarness}.sol`,
`test/FrameworkBoundary.t.sol`, `integration.ts` and `reproduce.mjs` in that example.

**Evidence:** Strict TypeScript and thirteen Foundry tests pass. They challenge
exact magic, wrong ERC-1271 magic, short/empty/reverting/dirty responses, malformed
LMS/HSS, profile/access rules and the disabled EntryPoint path. Actual
`SignatureChecker` calls verify genuine LMS and one-level HSS signatures.

Thirteen mined local outcomes include ten refusals and three successes: counter
0 → 7, authorized signer rotation, then replacement-key counter 7 → 11. Wrong
key, changed instruction, other account/chain, malformed signature, direct batch
execution/rotation, replay, queued old epoch and old key are rejected with protected
state unchanged. Those successes used 314,318 / 317,288 / 280,190 total gas on the
recorded run. Fresh keys vary costs.

```sh
make verify-framework
# Or from examples/openzeppelin:
node reproduce.mjs /absolute/path/to/pq-verify-0.1.0.tgz
```

The runner installs that actual tarball, builds shipped contracts/signer, creates
fresh keys, starts a loopback chain and stops it in `finally`. Exact public receipts,
source hashes, final state and archive hash are in `openzeppelin-results.json` and
`openzeppelin-release.json` there, with a copy in `evidence/openzeppelin.json`.
An initial artifact-path error was corrected and the full run passed. Review also
disabled the untested inherited EntryPoint route and added its regression.

**Limitations:** Local direct-relay example, not production approval or human
adoption. One HSS level through the checker is not a production HSS signer.
No native Ethereum quantum resistance, professional audit or custody guarantee.
Primary source: [OpenZeppelin v5.5.0](https://github.com/OpenZeppelin/openzeppelin-contracts/tree/v5.5.0).
