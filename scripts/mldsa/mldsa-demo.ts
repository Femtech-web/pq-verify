/** Local-only, genuine LMS -> seed-validated ML-DSA-44 -> LMS migration. */
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { closeSync, fsyncSync, mkdirSync, mkdtempSync, openSync, readFileSync, writeFileSync } from 'node:fs';
import { join, resolve } from 'node:path';
import {
  concatHex,
  createPublicClient,
  createWalletClient,
  encodeFunctionData,
  hexToBytes,
  http,
  keccak256,
  padHex,
  parseAbi,
  toHex,
  type Abi,
  type Address,
  type Hex,
} from 'viem';
import { mnemonicToAccount } from 'viem/accounts';
import { anvil } from 'viem/chains';
import { accountAbi, authorizationDigest, prepareAuthorization, type Authorization } from '../../src/authorization.js';
import { prepareSignerRotation } from '../../src/migration.js';
import { signDigest } from '../../src/signing.js';

const rpc = process.env.LOCAL_RPC_URL ?? 'http://127.0.0.1:8555';
assert(['127.0.0.1', 'localhost', '[::1]'].includes(new URL(rpc).hostname));
const client = createPublicClient({ chain: anvil, transport: http(rpc), cacheTime: 0 });
assert.equal(await client.getChainId(), 31337);
const wallet = createWalletClient({
  chain: anvil,
  transport: http(rpc),
  account: mnemonicToAccount('test test test test test test test test test test test junk'),
});
mkdirSync('.secrets', { recursive: true, mode: 0o700 });
const work = mkdtempSync(resolve('.secrets/mldsa-'));
for (const directory of [work, resolve('.secrets'), resolve('.')]) {
  const fd = openSync(directory, 'r');
  try {
    fsyncSync(fd);
  } finally {
    closeSync(fd);
  }
}
const python = resolve('.cache/mldsa-venv/bin/python');
const signer = resolve('signer/pq-lms');
const lmsDirectory = join(work, 'lms');
const lmsKey = JSON.parse(execFileSync(signer, ['keygen', '--dir', lmsDirectory], { encoding: 'utf8' }))
  .publicKey as Hex;
const keyCommand = (command: string, directory: string, digest?: Hex) =>
  JSON.parse(
    execFileSync(
      python,
      ['scripts/mldsa/mldsa-key.py', command, '--dir', directory, ...(digest ? ['--digest', digest] : [])],
      { encoding: 'utf8' },
    ),
  );
const mldsaDirectory = join(work, 'mldsa'),
  wrongDirectory = join(work, 'untrusted-mldsa');
const registration = keyCommand('provision', mldsaDirectory) as {
  publicKey: Hex;
  preparedBlob: Hex;
  validation: Record<string, boolean>;
};
const wrong = keyCommand('provision', wrongDirectory) as typeof registration;
assert(Object.values(registration.validation).every(value => value === true));
type Artifact = {
  abi: Abi;
  bytecode: { object: Hex };
  deployedBytecode: { object: Hex; immutableReferences?: Record<string, { start: number; length: number }[]> };
};
const artifact = (name: string): Artifact =>
  JSON.parse(
    readFileSync(`${name === 'MLDSA44Verifier' ? 'algorithms/mldsa44/' : ''}out/${name}.sol/${name}.json`, 'utf8'),
  );
const deployments: Record<string, unknown> = {};
async function deploy(name: string, args: readonly unknown[] = []) {
  const a = artifact(name);
  const hash = await wallet.deployContract({ abi: a.abi, bytecode: a.bytecode.object, args, gas: 8_000_000n });
  const receipt = await client.waitForTransactionReceipt({ hash });
  assert.equal(receipt.status, 'success');
  assert(receipt.contractAddress);
  deployments[name] = { address: receipt.contractAddress, receipt };
  return receipt.contractAddress;
}
async function deployData(name: string, runtime: Hex) {
  const length = (runtime.length - 2) / 2;
  assert(length <= 24576);
  const init = concatHex([
    '0x61',
    toHex(length, { size: 2 }),
    '0x600e60003961',
    toHex(length, { size: 2 }),
    '0x6000f3',
    runtime,
  ]);
  const hash = await wallet.sendTransaction({ data: init, gas: 6_000_000n });
  const receipt = await client.waitForTransactionReceipt({ hash });
  assert.equal(receipt.status, 'success');
  assert(receipt.contractAddress);
  assert.equal(await client.getCode({ address: receipt.contractAddress }), runtime);
  deployments[name] = { address: receipt.contractAddress, receipt, runtimeCode: runtime };
  return receipt.contractAddress;
}
const helperRuntime = `0x${readFileSync('algorithms/mldsa44/helpers/f1600_170.hex', 'utf8').trim()}` as Hex;
assert.equal(keccak256(helperRuntime), '0x4afb4435879cdf8e50474c7aab2bc3a679caed432550ad6dba64f509309a817b');
const helper = await deployData('KeccakHelper', helperRuntime);
const blob = await deployData('PreparedPublicKey', registration.preparedBlob);
const core = await deploy('MLDSA44Verifier', [helper]);
const expectedCore = hexToBytes(artifact('MLDSA44Verifier').deployedBytecode.object);
const references = Object.values(artifact('MLDSA44Verifier').deployedBytecode.immutableReferences ?? {});
assert.equal(references.length, 1);
for (const item of references[0]) {
  assert.equal(item.length, 32);
  expectedCore.set(hexToBytes(padHex(helper, { size: 32 })), item.start);
}
assert.equal(
  await client.getCode({ address: core }),
  toHex(expectedCore),
  'core must match locally compiled artifact with exact helper',
);
const verifier = await deploy('ERC7913MLDSA44Verifier', [
  core,
  keccak256(toHex(expectedCore)),
  blob,
  keccak256(registration.preparedBlob),
  registration.publicKey,
]);
const lmsVerifier = await deploy('ERC7913LMSVerifier');
const account = await deploy('PQAccount', [lmsVerifier, lmsKey, 0n]);
const counter = await deploy('ProtectedCounter', [account]);
const counterAbi = parseAbi(['function setNumber(uint256)', 'function number() view returns (uint256)']);
const deadline = (await client.getBlock()).timestamp + 3600n;
const prepare = (number: bigint) =>
  prepareAuthorization(client, account, {
    target: counter,
    value: 0n,
    deadline,
    callGas: 100_000n,
    data: encodeFunctionData({ abi: counterAbi, functionName: 'setNumber', args: [number] }),
  });
const lmsSign = (a: Authorization, rotation = false) =>
  signDigest(signer, lmsDirectory, authorizationDigest(a), { rotation });
const mldsaSign = (a: Authorization, directory = mldsaDirectory) =>
  keyCommand('sign', directory, authorizationDigest(a)).signature as Hex;
const observations: unknown[] = [];
async function execute(
  label: string,
  a: Authorization,
  signature: Hex,
  expected: 'success' | 'reverted',
  nonce: bigint,
  epoch: bigint,
  number: bigint,
  activeVerifier: Address,
  publicKey: Hex,
) {
  const data = encodeFunctionData({
    abi: accountAbi,
    functionName: 'execute',
    args: [a.target, a.value, a.data, a.callGas, a.nonce, a.deadline, signature],
  });
  const hash = await wallet.sendTransaction({ to: account, data, gas: 3_000_000n });
  const receipt = await client.waitForTransactionReceipt({ hash });
  assert.equal(receipt.status, expected, label);
  assert(receipt.gasUsed < 3_000_000n, 'failure must not be out of gas');
  const state = await Promise.all([
    client.readContract({ address: account, abi: accountAbi, functionName: 'nonce', blockNumber: receipt.blockNumber }),
    client.readContract({
      address: account,
      abi: accountAbi,
      functionName: 'signerEpoch',
      blockNumber: receipt.blockNumber,
    }),
    client.readContract({
      address: counter,
      abi: counterAbi,
      functionName: 'number',
      blockNumber: receipt.blockNumber,
    }),
    client.readContract({
      address: account,
      abi: accountAbi,
      functionName: 'verifier',
      blockNumber: receipt.blockNumber,
    }),
    client.readContract({
      address: account,
      abi: accountAbi,
      functionName: 'publicKey',
      blockNumber: receipt.blockNumber,
    }),
  ]);
  assert.deepEqual(
    state.map(v => (typeof v === 'string' ? v.toLowerCase() : v)),
    [nonce, epoch, number, activeVerifier.toLowerCase(), publicKey.toLowerCase()],
  );
  observations.push({
    label,
    authorization: a,
    signature,
    digest: authorizationDigest(a),
    receipt,
    expectedState: { nonce, epoch, number, verifier: activeVerifier, publicKey },
  });
  console.log(`${label}: ${receipt.status}, ${receipt.gasUsed} gas`);
}
const initial = await prepare(1n);
await execute('initial-lms-action', initial, lmsSign(initial), 'success', 1n, 1n, 1n, lmsVerifier, lmsKey);
const oldFuture = Object.freeze({ ...(await prepare(99n)), nonce: 4n });
const oldFutureSignature = lmsSign(oldFuture);
const oldQueued = Object.freeze({ ...(await prepare(88n)), nonce: 2n });
const oldQueuedSignature = lmsSign(oldQueued);
const policy = await Promise.all(
  [lmsVerifier, verifier].map(async address => ({
    address,
    runtimeCodeHash: keccak256((await client.getCode({ address }))!),
  })),
);
const acceptances: unknown[] = [];
const migration = await prepareSignerRotation(
  client,
  account,
  { verifier, publicKey: registration.publicKey, deadline },
  policy,
  digest => {
    const signature = keyCommand('sign', mldsaDirectory, digest).signature as Hex;
    acceptances.push({ scheme: 'ML-DSA-44', publicKey: registration.publicKey, digest, signature });
    return signature;
  },
);
await execute(
  'lms-authorizes-mldsa-registration',
  migration,
  lmsSign(migration, true),
  'success',
  2n,
  2n,
  1n,
  verifier,
  registration.publicKey,
);
await execute(
  'queued-lms-instruction-rejected',
  oldQueued,
  oldQueuedSignature,
  'reverted',
  2n,
  2n,
  1n,
  verifier,
  registration.publicKey,
);
const next = await prepare(7n),
  signature = mldsaSign(next);
await execute(
  'wrong-mldsa-key-rejected',
  next,
  mldsaSign(next, wrongDirectory),
  'reverted',
  2n,
  2n,
  1n,
  verifier,
  registration.publicKey,
);
const modified = Object.freeze({
  ...next,
  data: encodeFunctionData({ abi: counterAbi, functionName: 'setNumber', args: [8n] }),
});
await execute(
  'modified-mldsa-action-rejected',
  modified,
  signature,
  'reverted',
  2n,
  2n,
  1n,
  verifier,
  registration.publicKey,
);
await execute(
  'mldsa-authorized-state-change',
  next,
  signature,
  'success',
  3n,
  2n,
  7n,
  verifier,
  registration.publicKey,
);
await execute('mldsa-replay-rejected', next, signature, 'reverted', 3n, 2n, 7n, verifier, registration.publicKey);
const back = await prepareSignerRotation(
  client,
  account,
  { verifier: lmsVerifier, publicKey: lmsKey, deadline },
  policy,
  digest => {
    const signature = signDigest(signer, lmsDirectory, digest, { rotation: true });
    acceptances.push({ scheme: 'LMS', publicKey: lmsKey, digest, signature });
    return signature;
  },
);
await execute('mldsa-authorizes-return-to-lms', back, mldsaSign(back), 'success', 4n, 3n, 7n, lmsVerifier, lmsKey);
await execute(
  'old-lms-authorization-does-not-revive',
  oldFuture,
  oldFutureSignature,
  'reverted',
  4n,
  3n,
  7n,
  lmsVerifier,
  lmsKey,
);
const restored = await prepare(11n);
await execute(
  'restored-lms-new-epoch-action',
  restored,
  lmsSign(restored),
  'success',
  5n,
  3n,
  11n,
  lmsVerifier,
  lmsKey,
);
writeFileSync(
  'evidence/mldsa-local.json',
  JSON.stringify(
    {
      scope: 'local Cancun genuine cross-family migration with trusted-client seed-bound ML-DSA registration',
      chainId: 31337,
      account,
      counter,
      verifier,
      lmsVerifier,
      core,
      helper,
      blob,
      lmsKey,
      mldsaKey: registration.publicKey,
      wrongMldsaKey: wrong.publicKey,
      registrationValidation: registration.validation,
      preparedBlob: registration.preparedBlob,
      deployments,
      observations,
      acceptances,
      sourceSha256: Object.fromEntries(
        [
          'contracts/experimental/ERC7913MLDSA44Verifier.sol',
          'algorithms/mldsa44/registration.py',
          'scripts/mldsa/mldsa-key.py',
          'scripts/mldsa/mldsa-demo.ts',
          'algorithms/mldsa44/UPSTREAM.json',
        ].map(p => [p, createHash('sha256').update(readFileSync(p)).digest('hex')]),
      ),
      limits: [
        'Local development only; no new public-chain transaction',
        'Private seed generation/binding is producer-side trusted-host evidence, not public onchain proof',
        'Unvalidated owner-selected prepared blobs remain unsafe; no arbitrary-import registration supported',
        'Educational Python signer is not production custody',
        'Upstream Keccak core generator is unavailable; pinned runtime and behavioral tests do not repair provenance',
      ],
    },
    (_, value) => (typeof value === 'bigint' ? value.toString() : value),
    2,
  ) + '\n',
);
