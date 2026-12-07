/** Genuine LMS signatures + actual local receipts under controlled transport faults. */
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { closeSync, fsyncSync, mkdirSync, mkdtempSync, openSync, readFileSync, writeFileSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import {
  createPublicClient,
  createTestClient,
  createWalletClient,
  custom,
  encodeFunctionData,
  http,
  keccak256,
  parseAbi,
  type Abi,
  type Address,
  type Hex,
} from 'viem';
import { mnemonicToAccount } from 'viem/accounts';
import { anvil } from 'viem/chains';
import { accountAbi, authorizationDigest, prepareAuthorization, type Authorization } from '../../src/authorization.js';
import { prepareSignerRotation } from '../../src/migration.js';
import { signDigest } from '../../src/signing.js';
import {
  broadcastSubmission,
  inspectSubmission,
  loadSubmission,
  persistSubmission,
  SubmissionUncertainError,
  type SubmissionRecord,
} from '../../src/submission.js';

const rpc = process.env.LOCAL_RPC_URL ?? 'http://127.0.0.1:8551';
if (!['localhost', '127.0.0.1', '[::1]'].includes(new URL(rpc).hostname))
  throw new Error('Local lifecycle requires loopback RPC');
const client = createPublicClient({ chain: anvil, transport: http(rpc, { retryCount: 0 }), cacheTime: 0 });
assert.equal(await client.getChainId(), 31337);
const control = createTestClient({ chain: anvil, mode: 'anvil', transport: http(rpc) });
// Published development mnemonic; no operator credentials or .env are read.
const mnemonic = 'test test test test test test test test test test test junk';
const relayers = [0, 1].map(addressIndex => mnemonicToAccount(mnemonic, { addressIndex }));
const wallet = createWalletClient({ chain: anvil, account: relayers[0], transport: http(rpc) });
const binary = resolve('signer/pq-lms');
mkdirSync('.secrets', { recursive: true, mode: 0o700 });
const working = mkdtempSync(resolve('.secrets/lifecycle-'));
const outbox = join(working, 'outbox');
mkdirSync(outbox, { mode: 0o700 });
// Provision test directory entries before relying on the outbox's file durability.
for (const path of [outbox, working, dirname(working), dirname(dirname(working))]) {
  const fd = openSync(path, 'r');
  try {
    fsyncSync(fd);
  } finally {
    closeSync(fd);
  }
}
const keyDirectories = [join(working, 'first'), join(working, 'replacement')];
const keys = keyDirectories.map(
  dir => JSON.parse(execFileSync(binary, ['keygen', '--dir', dir], { encoding: 'utf8' })).publicKey as Hex,
);
const nextLeaf = (i: number) =>
  JSON.parse(execFileSync(binary, ['status', '--dir', keyDirectories[i]], { encoding: 'utf8' })).nextLeaf as number;
const signatures: { name: string; publicKey: Hex; digest: Hex; signature: Hex }[] = [];
function sign(i: number, a: Authorization, name: string, rotation = false) {
  const digest = authorizationDigest(a);
  const signature = signDigest(binary, keyDirectories[i], digest, { rotation });
  signatures.push({ name, publicKey: keys[i], digest, signature });
  return signature;
}
function artifact(name: string) {
  return JSON.parse(readFileSync(`out/${name}.sol/${name}.json`, 'utf8')) as { abi: Abi; bytecode: { object: Hex } };
}
async function deploy(name: string, args: readonly unknown[] = []) {
  const code = artifact(name);
  const hash = await wallet.deployContract({ abi: code.abi, bytecode: code.bytecode.object, args });
  const receipt = await client.waitForTransactionReceipt({ hash });
  assert.equal(receipt.status, 'success');
  assert(receipt.contractAddress);
  return receipt.contractAddress;
}
const verifier = await deploy('ERC7913LMSVerifier');
const replacementVerifier = await deploy('ERC7913LMSVerifier');
const account = await deploy('PQAccount', [verifier, keys[0], 0n]);
const counter = await deploy('ProtectedCounter', [account]);
const faultTarget = await deploy('LifecycleTarget', [account, relayers[0].address]);
const targetAbi = parseAbi([
  'function setNumber(uint256)',
  'function number() view returns (uint256)',
  'function recover()',
]);
const deadline = (await client.getBlock()).timestamp + 3600n;
const prepare = (number: bigint, target: Address = counter) =>
  prepareAuthorization(client, account, {
    target,
    value: 0n,
    deadline,
    callGas: 100_000n,
    data: encodeFunctionData({ abi: targetAbi, functionName: 'setNumber', args: [number] }),
  });
async function envelope(a: Authorization, signature: Hex, relayer = 0, priority = 1_000_000_000n) {
  const sender = relayers[relayer];
  const raw = await sender.signTransaction({
    type: 'eip1559',
    chainId: 31337,
    nonce: await client.getTransactionCount({ address: sender.address, blockTag: 'pending' }),
    to: account,
    value: 0n,
    gas: 1_000_000n,
    maxFeePerGas: priority * 4n,
    maxPriorityFeePerGas: priority,
    data: encodeFunctionData({
      abi: accountAbi,
      functionName: 'execute',
      args: [a.target, a.value, a.data, a.callGas, a.nonce, a.deadline, signature],
    }),
  });
  return persistSubmission(outbox, a, signature, raw);
}
const observations: unknown[] = [];
async function observe(
  name: string,
  record: SubmissionRecord,
  expected: 'success' | 'reverted',
  nonce: bigint,
  epoch: bigint,
  number: bigint,
  key: Hex,
  activeVerifier: Address,
) {
  const receipt = await client.waitForTransactionReceipt({ hash: record.id });
  const result = await inspectSubmission(client, await loadSubmission(record.file));
  if (result.execution !== expected) {
    const block = await client.getBlock({ blockNumber: receipt.blockNumber, includeTransactions: true });
    const trace = (await client.request({
      method: 'debug_traceTransaction',
      params: [record.id, { disableStorage: true, disableStack: true, enableMemory: false }],
    } as never)) as { returnValue?: string };
    console.error({
      scenario: name,
      execution: result.execution,
      revert: trace.returnValue,
      block: block.transactions.map(tx => ({
        hash: tx.hash,
        from: tx.from,
        index: tx.transactionIndex,
        priority: tx.maxPriorityFeePerGas?.toString(),
        maxFee: tx.maxFeePerGas?.toString(),
      })),
    });
  }
  assert.equal(result.status, 'mined');
  assert.equal(result.execution, expected);
  assert(receipt.gasUsed < 1_000_000n, 'Negative result must not be out of gas');
  const state = await Promise.all([
    client.readContract({ address: account, abi: accountAbi, functionName: 'nonce', blockNumber: receipt.blockNumber }),
    client.readContract({
      address: account,
      abi: accountAbi,
      functionName: 'signerEpoch',
      blockNumber: receipt.blockNumber,
    }),
    client.readContract({ address: counter, abi: targetAbi, functionName: 'number', blockNumber: receipt.blockNumber }),
    client.readContract({
      address: account,
      abi: accountAbi,
      functionName: 'publicKey',
      blockNumber: receipt.blockNumber,
    }),
    client.readContract({
      address: account,
      abi: accountAbi,
      functionName: 'verifier',
      blockNumber: receipt.blockNumber,
    }),
  ]);
  assert.deepEqual(
    state.map(v => (typeof v === 'string' ? v.toLowerCase() : v)),
    [nonce, epoch, number, key.toLowerCase(), activeVerifier.toLowerCase()],
  );
  observations.push({
    name,
    authorization: record.authorization,
    signature: record.signature,
    serializedTransaction: record.serializedTransaction,
    transactionHash: record.id,
    expected,
    blockNumber: receipt.blockNumber,
    blockHash: receipt.blockHash,
    gasUsed: receipt.gasUsed,
    stateAfterBlock: { nonce, signerEpoch: epoch, number, publicKey: key, verifier: activeVerifier },
  });
}
// Inject transport faults around a real RPC send, without changing what Anvil executes.
function faultClient(afterSend: boolean) {
  let sends = 0;
  const fault = createPublicClient({
    chain: anvil,
    cacheTime: 0,
    transport: custom(
      {
        request: async request => {
          if (request.method === 'eth_sendRawTransaction') {
            sends++;
            if (afterSend) await client.request(request as never);
            throw new Error('Controlled local transport interruption');
          }
          return client.request(request as never);
        },
      },
      { retryCount: 0 },
    ),
  });
  return { fault, sends: () => sends };
}
const first = await prepare(42n),
  firstSig = sign(0, first, 'lost-ack');
const firstLeaf = nextLeaf(0),
  firstRecord = await envelope(first, firstSig);
const lostAck = faultClient(true);
await assert.rejects(broadcastSubmission(lostAck.fault, firstRecord), SubmissionUncertainError);
assert.equal(lostAck.sends(), 1);
await observe('accepted-but-acknowledgement-lost', firstRecord, 'success', 1n, 1n, 42n, keys[0], verifier);
assert.equal(signDigest(binary, keyDirectories[0], authorizationDigest(first)), firstSig);
assert.equal(nextLeaf(0), firstLeaf);
assert.equal((await broadcastSubmission(lostAck.fault, await loadSubmission(firstRecord.file))).execution, 'success');
assert.equal(lostAck.sends(), 1, 'Mined retry must not rebroadcast');

const second = await prepare(43n),
  secondSig = sign(0, second, 'outage-before-send');
const secondLeaf = nextLeaf(0),
  secondRecord = await envelope(second, secondSig);
const offline = faultClient(false);
await assert.rejects(broadcastSubmission(offline.fault, secondRecord), SubmissionUncertainError);
assert.equal((await inspectSubmission(client, await loadSubmission(secondRecord.file))).status, 'ready');
await broadcastSubmission(client, await loadSubmission(secondRecord.file));
await observe('unsubmitted-envelope-retried-unchanged', secondRecord, 'success', 2n, 1n, 43n, keys[0], verifier);
assert.equal(nextLeaf(0), secondLeaf);

const failing = await prepare(44n, faultTarget),
  failingSig = sign(0, failing, 'downstream-failure');
const failureLeaf = nextLeaf(0),
  failedRecord = await envelope(failing, failingSig);
await broadcastSubmission(client, failedRecord);
await observe('signature-accepted-downstream-write-reverted', failedRecord, 'reverted', 2n, 1n, 43n, keys[0], verifier);
assert.equal(await client.readContract({ address: faultTarget, abi: targetAbi, functionName: 'number' }), 0n);
const recovered = await wallet.writeContract({ address: faultTarget, abi: targetAbi, functionName: 'recover' });
await client.waitForTransactionReceipt({ hash: recovered });
// Explicit operator decision: a new native envelope contains the exact SAME PQ authorization/signature.
const retry = await envelope(failing, failingSig);
assert.notEqual(retry.id, failedRecord.id);
await broadcastSubmission(client, retry);
await observe('operator-reviewed-new-envelope-same-PQ-signature', retry, 'success', 3n, 1n, 43n, keys[0], verifier);
assert.equal(await client.readContract({ address: faultTarget, abi: targetAbi, functionName: 'number' }), 44n);
assert.equal(nextLeaf(0), failureLeaf, 'An onchain revert never refunds an LMS leaf');

const pendingAction = await prepare(66n),
  pendingSig = sign(0, pendingAction, 'old-operation-pending');
const future = Object.freeze({ ...(await prepare(88n)), nonce: 6n });
const futureSig = sign(0, future, 'retired-future-authorization');
const approved = await Promise.all(
  [verifier, replacementVerifier].map(async address => ({
    address,
    runtimeCodeHash: keccak256((await client.getCode({ address }))!),
  })),
);
async function rotation(destinationVerifier: Address, keyIndex: number) {
  return prepareSignerRotation(
    client,
    account,
    { verifier: destinationVerifier, publicKey: keys[keyIndex], deadline },
    approved,
    digest => {
      const signature = signDigest(binary, keyDirectories[keyIndex], digest, { rotation: true });
      signatures.push({ name: 'destination-key-acceptance', publicKey: keys[keyIndex], digest, signature });
      return signature;
    },
  );
}
await control.setAutomine(false);
try {
  const pending = await envelope(pendingAction, pendingSig);
  assert.equal((await broadcastSubmission(client, pending)).status, 'pending');
  const change = await rotation(replacementVerifier, 1);
  const rotationRecord = await envelope(change, sign(0, change, 'rotation-during-pending', true), 1, 5_000_000_000n);
  assert.equal((await broadcastSubmission(client, rotationRecord)).status, 'pending');
  await control.mine({ blocks: 1 });
  await observe(
    'approved-rotation-wins-pending-race',
    rotationRecord,
    'success',
    4n,
    2n,
    43n,
    keys[1],
    replacementVerifier,
  );
  await observe(
    'pending-old-action-rejected-after-rotation',
    pending,
    'reverted',
    4n,
    2n,
    43n,
    keys[1],
    replacementVerifier,
  );
} finally {
  await control.setAutomine(true);
}

const newAction = await prepare(55n),
  newRecord = await envelope(newAction, sign(1, newAction, 'new-key-control'));
await broadcastSubmission(client, newRecord);
await observe('replacement-key-controls-next-action', newRecord, 'success', 5n, 2n, 55n, keys[1], replacementVerifier);
const back = await rotation(verifier, 0),
  backRecord = await envelope(back, sign(1, back, 'explicit-return-to-earlier-key', true));
await broadcastSubmission(client, backRecord);
await observe(
  'owner-explicitly-reinstalls-earlier-key-at-new-epoch',
  backRecord,
  'success',
  6n,
  3n,
  55n,
  keys[0],
  verifier,
);
const retired = await envelope(future, futureSig);
assert.equal((await broadcastSubmission(client, retired)).status, 'needs-review');
// Negative control deliberately bypasses SDK preflight; the contract must independently reject it.
await client.sendRawTransaction({ serializedTransaction: retired.serializedTransaction });
await observe('old-future-authorization-does-not-revive', retired, 'reverted', 6n, 3n, 55n, keys[0], verifier);

writeFileSync(
  'evidence/lifecycle.json',
  JSON.stringify(
    {
      environment: { network: 'disposable-local-anvil', chainId: 31337, evmVersion: 'cancun', ordering: 'fees' },
      sourceCommit: execFileSync('git', ['rev-parse', 'HEAD'], { encoding: 'utf8' }).trim(),
      sourceDirty:
        execFileSync('git', ['status', '--porcelain', '--', '.', ':(exclude)evidence'], { encoding: 'utf8' }).trim()
          .length > 0,
      sourceSha256: Object.fromEntries(
        [
          'scripts/lifecycle/lifecycle.ts',
          'scripts/lifecycle/lifecycle.py',
          'examiner/lifecycle.py',
          'examiner/lifecycle_controls.py',
          'examiner/rfc8554.py',
          'examiner/live.py',
          'src/authorization.ts',
          'src/migration.ts',
          'src/signing.ts',
          'src/submission.ts',
          'signer/internal/keystore/keystore.go',
          'signer/internal/hbs/hbs.go',
          'test/utils/LifecycleTarget.sol',
          'contracts/accounts/PQAccount.sol',
          'contracts/adapters/ERC7913LMSVerifier.sol',
          'contracts/crypto/LMS.sol',
        ].map(file => [file, createHash('sha256').update(readFileSync(file)).digest('hex')]),
      ),
      account,
      counter,
      faultTarget,
      verifiers: [verifier, replacementVerifier],
      guarantees: {
        lostAcknowledgementReconciled: true,
        exactRawRetry: true,
        cachedSignatureNoExtraLeaf: true,
        downstreamWriteAndNonceRolledBack: true,
        reviewedEnvelopeReuseNoExtraLeaf: true,
        pendingOldOperationRejectedAfterRotation: true,
        oldAuthorizationsCannotReviveAtNewEpoch: true,
      },
      observations,
      signatures,
      limitations: [
        'Controlled local transport faults, not a production network outage',
        'Reloaded durable records; actual OS-process crash coverage is in Go tests',
        'No cross-algorithm verifier was implemented',
        'No hardware custody, clone prevention, whole-state rollback protection, finality or throughput claim',
      ],
    },
    (_, value) => (typeof value === 'bigint' ? value.toString() : value),
    2,
  ) + '\n',
);
console.log(
  `Local lifecycle: ${observations.length} mined outcomes; exact retries, rollback, migration race and retired epoch checked.`,
);
