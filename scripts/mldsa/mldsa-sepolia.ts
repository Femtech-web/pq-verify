/**
 * Sepolia run of one account across signature families: LMS -> ML-DSA-44 -> composite
 * (ECDSA + ML-DSA-44), with mined refusals at each stage. Resumable: every sent transaction
 * hash is saved before waiting, so a rerun finishes it instead of sending another.
 *
 *   node --env-file=.env --import tsx scripts/mldsa/mldsa-sepolia.ts
 */
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { existsSync, mkdirSync, mkdtempSync, readFileSync, renameSync, writeFileSync } from 'node:fs';
import { join, resolve } from 'node:path';
import {
  concatHex,
  createPublicClient,
  createWalletClient,
  encodeDeployData,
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
  toFunctionSelector,
  type TransactionReceipt,
} from 'viem';
import { generatePrivateKey, privateKeyToAccount } from 'viem/accounts';
import { sepolia } from 'viem/chains';
import {
  accountAbi,
  authorizationDigest,
  estimateCallGas,
  prepareAuthorization,
  type Authorization,
} from '../../src/authorization.js';
import { prepareSignerRotation, rotationCallGas } from '../../src/migration.js';
import { signDigest } from '../../src/signing.js';

const LMS_VERIFIER = '0xbc85baed7912ecabc44eb8c2ec1b66a61b1a4ac4' as Address;
const rpc = process.env.SEPOLIA_RPC_URL;
const relayerKey = process.env.SEPOLIA_PRIVATE_KEY?.trim();
if (!rpc || !relayerKey) throw new Error('SEPOLIA_RPC_URL and SEPOLIA_PRIVATE_KEY are required');
// The bounds protect the funded relayer: 0.01 testnet ETH in total, at most 5 gwei. A local
// Sepolia fork (loopback RPC) spends only fork balances, so it is exempt.
const fork = ['127.0.0.1', 'localhost', '[::1]'].includes(new URL(rpc).hostname);
const FEE_BOUND = fork ? 2n ** 128n : 10_000_000_000_000_000n;
const GAS_PRICE_BOUND = fork ? 2n ** 128n : 5_000_000_000n;
const transport = http(rpc, { timeout: 30_000, retryCount: 2 });
const client = createPublicClient({ chain: sepolia, transport, cacheTime: 0 });
assert.equal(await client.getChainId(), sepolia.id);
const wallet = createWalletClient({
  chain: sepolia,
  // Never resend automatically: a lost response must not become a second transaction.
  transport: http(rpc, { timeout: 30_000, retryCount: 0 }),
  account: privateKeyToAccount((relayerKey.startsWith('0x') ? relayerKey : `0x${relayerKey}`) as Hex),
});

type Artifact = { abi: Abi; bytecode: { object: Hex }; deployedBytecode: { object: Hex } };
const artifact = (name: string): Artifact =>
  JSON.parse(
    readFileSync(`${name === 'MLDSA44Verifier' ? 'algorithms/mldsa44/' : ''}out/${name}.sol/${name}.json`, 'utf8'),
  );
assert.equal(
  await client.getCode({ address: LMS_VERIFIER }),
  artifact('ERC7913LMSVerifier').deployedBytecode.object,
  'the reused LMS verifier must match the current source',
);

interface Sent {
  transactionHash: Hex;
  blockNumber: string;
  status: TransactionReceipt['status'];
  gasUsed: string;
  effectiveGasPrice: string;
}
type Signed = { label: string; authorization: Authorization; signature: Hex; digest: Hex };
interface Observation extends Sent, Signed {
  stateAfter: { nonce: string; epoch: string; number: string; verifier: Address; publicKey: Hex };
}
interface State {
  relayer: Address;
  work: string;
  deployments: Record<string, Sent & { address: Address }>;
  observations: Observation[];
  acceptances: { scheme: string; publicKey: Hex; digest: Hex; signature: Hex }[];
  pending?: { step: string; transactionHash: Hex; gas: string; signed?: Signed };
  nextNonce?: number;
  lastBlock?: string;
  wordGas?: string;
  fees: string;
}
const statePath = resolve('.secrets/sepolia-mldsa.json');
mkdirSync('.secrets', { recursive: true, mode: 0o700 });
const state: State = existsSync(statePath)
  ? JSON.parse(readFileSync(statePath, 'utf8'))
  : {
      relayer: wallet.account.address,
      work: mkdtempSync(resolve('.secrets/sepolia-mldsa-')),
      deployments: {},
      observations: [],
      acceptances: [],
      fees: '0',
    };
assert.equal(state.relayer.toLowerCase(), wallet.account.address.toLowerCase(), 'saved run uses another relayer');
const save = () => {
  writeFileSync(
    statePath + '.tmp',
    JSON.stringify(state, (_, v) => (typeof v === 'bigint' ? v.toString() : v), 2) + '\n',
    { mode: 0o600 },
  );
  renameSync(statePath + '.tmp', statePath);
};
save();

// Keys: LMS (initial signer), ML-DSA-44 (and a second one for wrong-key refusals), ECDSA.
const signer = resolve('signer/pq-lms');
const python = resolve('.cache/mldsa-venv/bin/python');
const lmsDirectory = join(state.work, 'lms');
const lmsKey = JSON.parse(
  execFileSync(signer, [existsSync(lmsDirectory) ? 'pubkey' : 'keygen', '--dir', lmsDirectory], { encoding: 'utf8' }),
).publicKey as Hex;
const mldsa = (command: string, directory: string, digest?: Hex) =>
  JSON.parse(
    execFileSync(
      python,
      ['scripts/mldsa/mldsa-key.py', command, '--dir', directory, ...(digest ? ['--digest', digest] : [])],
      { encoding: 'utf8' },
    ),
  );
const mldsaDirectory = join(state.work, 'mldsa');
const wrongDirectory = join(state.work, 'untrusted-mldsa');
const registration = mldsa(existsSync(mldsaDirectory) ? 'public' : 'provision', mldsaDirectory) as {
  publicKey: Hex;
  preparedBlob: Hex;
  validation: Record<string, boolean>;
};
const wrong = mldsa(existsSync(wrongDirectory) ? 'public' : 'provision', wrongDirectory) as typeof registration;
assert(Object.values(registration.validation).every(Boolean), 'ML-DSA registration must validate');
const ecdsaFile = join(state.work, 'ecdsa.json');
if (!existsSync(ecdsaFile))
  writeFileSync(ecdsaFile, JSON.stringify({ privateKey: generatePrivateKey() }), { mode: 0o600, flag: 'wx' });
const ecdsa = privateKeyToAccount(JSON.parse(readFileSync(ecdsaFile, 'utf8')).privateKey);
const compositeKey = concatHex([ecdsa.address, registration.publicKey]);

let fees = BigInt(state.fees);
/** Sends once per step; a rerun waits for the saved hash instead of sending again. */
async function send(step: string, request?: { to?: Address; data: Hex; gas: bigint }, signed?: Signed) {
  if (state.pending?.step !== step) {
    assert(request, `${step} has nothing to send`);
    const { maxFeePerGas, maxPriorityFeePerGas } = await client.estimateFeesPerGas();
    assert(maxFeePerGas <= GAS_PRICE_BOUND, 'gas price above 5 gwei');
    fees += request.gas * maxFeePerGas;
    assert(fees <= FEE_BOUND, 'run exceeds its fee bound');
    state.fees = fees.toString();
    // A lagging node can report an old count; never go below the last nonce this run used.
    const counted = await client.getTransactionCount({ address: wallet.account.address, blockTag: 'pending' });
    const nonce = Math.max(counted, state.nextNonce ?? 0);
    const hash = await wallet.sendTransaction({ ...request, nonce, maxFeePerGas, maxPriorityFeePerGas });
    state.nextNonce = nonce + 1;
    state.pending = { step, transactionHash: hash, gas: request.gas.toString(), signed };
    save();
    console.log(`${step}: sent ${hash} (gas limit ${request.gas})`);
  }
  const { transactionHash, gas } = state.pending!;
  const receipt = await client.waitForTransactionReceipt({ hash: transactionHash, timeout: 600_000 });
  assert(receipt.gasUsed < BigInt(gas), `${step} ran out of gas`);
  state.lastBlock = receipt.blockNumber.toString();
  return receipt;
}
// Public RPCs balance across nodes that can trail by a block: retry reads made just after a receipt.
async function settled<T>(read: () => Promise<T | undefined>): Promise<T> {
  for (let attempt = 0; ; attempt++) {
    const value = await read().catch(error => {
      if (attempt >= 10) throw error;
    });
    if (value !== undefined) return value;
    if (attempt >= 10) throw new Error('RPC did not reach the expected state');
    await new Promise(done => setTimeout(done, 3_000));
  }
}
const codeAt = (address: Address) => settled(() => client.getCode({ address }));
/** Waits until the node serving reads has seen this run's latest receipt. */
const synced = () =>
  settled(async () => ((await client.getBlockNumber()) >= BigInt(state.lastBlock ?? 0) ? true : undefined));
const summary = (r: TransactionReceipt): Sent => ({
  transactionHash: r.transactionHash,
  blockNumber: r.blockNumber.toString(),
  status: r.status,
  gasUsed: r.gasUsed.toString(),
  effectiveGasPrice: r.effectiveGasPrice.toString(),
});

async function deploy(name: string, data: Hex): Promise<Address> {
  const done = state.deployments[name];
  if (done) return done.address;
  const estimate = await client.estimateGas({ account: wallet.account.address, data });
  const receipt = await send(name, { data, gas: (estimate * 11n) / 10n });
  assert.equal(receipt.status, 'success', `${name} deployment failed`);
  state.deployments[name] = { ...summary(receipt), address: receipt.contractAddress! };
  state.pending = undefined;
  save();
  console.log(`${name}: ${receipt.contractAddress} (${receipt.gasUsed} gas)`);
  return receipt.contractAddress!;
}
const rawDeployData = (runtime: Hex) => {
  const length = toHex((runtime.length - 2) / 2, { size: 2 });
  return concatHex(['0x61', length, '0x600e60003961', length, '0x6000f3', runtime]);
};
const contract = (name: string, args: readonly unknown[] = []) =>
  encodeDeployData({ abi: artifact(name).abi, bytecode: artifact(name).bytecode.object, args });

const helperRuntime = `0x${readFileSync('algorithms/mldsa44/helpers/f1600_170.hex', 'utf8').trim()}` as Hex;
assert.equal(keccak256(helperRuntime), '0x4afb4435879cdf8e50474c7aab2bc3a679caed432550ad6dba64f509309a817b');
const helper = await deploy('KeccakHelper', rawDeployData(helperRuntime));
const blob = await deploy('PreparedPublicKey', rawDeployData(registration.preparedBlob));
assert.equal(await codeAt(blob), registration.preparedBlob);
const core = await deploy('MLDSA44Verifier', contract('MLDSA44Verifier', [helper]));
const expectedCore = hexToBytes(artifact('MLDSA44Verifier').deployedBytecode.object);
for (const item of Object.values(
  (artifact('MLDSA44Verifier').deployedBytecode as { immutableReferences?: Record<string, { start: number }[]> })
    .immutableReferences ?? {},
)[0])
  expectedCore.set(hexToBytes(padHex(helper, { size: 32 })), item.start);
assert.equal(await codeAt(core), toHex(expectedCore), 'core must match the local artifact');
const mldsaVerifier = await deploy(
  'ERC7913MLDSA44Verifier',
  contract('ERC7913MLDSA44Verifier', [
    core,
    keccak256(toHex(expectedCore)),
    blob,
    keccak256(registration.preparedBlob),
    registration.publicKey,
  ]),
);
const compositeVerifier = await deploy(
  'ERC7913CompositeVerifier',
  contract('ERC7913CompositeVerifier', [mldsaVerifier]),
);
const account = await deploy('PQAccount', contract('PQAccount', [LMS_VERIFIER, lmsKey, 0n]));
const counter = await deploy('ProtectedCounter', contract('ProtectedCounter', [account]));

const counterAbi = parseAbi(['function setNumber(uint256)', 'function number() view returns (uint256)']);
const setNumber = (n: bigint) => encodeFunctionData({ abi: counterAbi, functionName: 'setNumber', args: [n] });
const deadline = async () => (await client.getBlock()).timestamp + 3600n;
const prepare = async (n: bigint) => {
  const call = { target: counter, value: 0n, data: setNumber(n) };
  return prepareAuthorization(client, account, {
    ...call,
    callGas: await estimateCallGas(client, account, call),
    deadline: await deadline(),
  });
};
const lmsSign = (a: Authorization | Hex, rotation = false) =>
  signDigest(signer, lmsDirectory, typeof a === 'string' ? a : authorizationDigest(a), { rotation });
const mldsaSign = (digest: Hex, directory = mldsaDirectory) => mldsa('sign', directory, digest).signature as Hex;
const compositeSign = async (digest: Hex, ecdsaSigner = ecdsa, mldsaDirectoryUsed = mldsaDirectory) =>
  concatHex([await ecdsaSigner.sign({ hash: digest }), mldsaSign(digest, mldsaDirectoryUsed)]);

const executeData = (a: Authorization, signature: Hex) =>
  encodeFunctionData({
    abi: accountAbi,
    functionName: 'execute',
    args: [a.target, a.value, a.data, a.callGas, a.nonce, a.deadline, signature],
  });
const read = async (blockNumber: bigint) => {
  const at = { blockNumber };
  const [nonce, epoch, verifier, publicKey, number] = await Promise.all([
    client.readContract({ address: account, abi: accountAbi, functionName: 'nonce', ...at }),
    client.readContract({ address: account, abi: accountAbi, functionName: 'signerEpoch', ...at }),
    client.readContract({ address: account, abi: accountAbi, functionName: 'verifier', ...at }),
    client.readContract({ address: account, abi: accountAbi, functionName: 'publicKey', ...at }),
    client.readContract({ address: counter, abi: counterAbi, functionName: 'number', ...at }),
  ]);
  return { nonce: nonce.toString(), epoch: epoch.toString(), number: number.toString(), verifier, publicKey };
};

const revertData = (error: unknown): Hex | undefined => {
  for (let e = error as { data?: unknown; cause?: unknown } | undefined; e; e = e.cause as typeof e)
    if (typeof e.data === 'string' && e.data.startsWith('0x')) return e.data as Hex;
};

/**
 * Sends one signed instruction. A refusal is first simulated and must revert with exactly
 * `refusal`; it is then mined with a generous gas limit, so the receipt cannot be mistaken
 * for an out-of-gas failure.
 */
async function step(
  label: string,
  make: () => Promise<{ authorization: Authorization; signature: Hex; sent?: Authorization }>,
  refusal?: 'InvalidSignature' | 'InvalidNonce',
) {
  if (state.observations.some(o => o.label === label)) return;
  let request: { to: Address; data: Hex; gas: bigint } | undefined;
  let signed: Signed | undefined;
  if (state.pending?.step !== label) {
    await synced();
    const { authorization, signature, sent = authorization } = await make();
    const data = executeData(sent, signature);
    let gas = 9_000_000n;
    if (refusal) {
      // Pinned to the latest receipt's block, so a lagging node cannot report stale state.
      const blockNumber = BigInt(state.lastBlock!);
      const error = await settled(() =>
        client
          .call({ account: wallet.account.address, to: account, data, blockNumber })
          .then(() => 'accepted', revertData),
      );
      assert.equal(error, toFunctionSelector(`${refusal}()`), `${label} must be refused with ${refusal}`);
    } else {
      gas = ((await client.estimateGas({ account: wallet.account.address, to: account, data })) * 12n) / 10n;
    }
    request = { to: account, data, gas };
    signed = { label, authorization: sent, signature, digest: authorizationDigest(sent) };
  }
  const receipt = await send(label, request, signed);
  assert.equal(receipt.status, refusal ? 'reverted' : 'success', label);
  const stateAfter = await settled(() => read(receipt.blockNumber));
  state.observations.push({ ...state.pending!.signed!, ...summary(receipt), stateAfter });
  state.pending = undefined;
  save();
  console.log(`${label}: ${receipt.status}, ${receipt.gasUsed} gas, counter ${stateAfter.number}`);
}

const policy = await Promise.all(
  [LMS_VERIFIER, mldsaVerifier, compositeVerifier].map(async address => ({
    address,
    runtimeCodeHash: keccak256(await codeAt(address)),
  })),
);
// The price of each new key word in a rotation: a first storage write on this chain, measured
// once while the counter is still zero and kept for the rest of the run.
state.wordGas ??= (
  await estimateCallGas(client, account, { target: counter, value: 0n, data: setNumber(1n) })
).toString();
const wordGas = BigInt(state.wordGas);
const rotation = async (verifier: Address, publicKey: Hex, scheme: string, prove: (d: Hex) => Promise<Hex> | Hex) => {
  const current = await client.readContract({ address: account, abi: accountAbi, functionName: 'publicKey' });
  return prepareSignerRotation(
    client,
    account,
    { verifier, publicKey, deadline: await deadline(), callGas: rotationCallGas(current, publicKey, wordGas) },
    policy,
    async digest => {
      const signature = await prove(digest);
      state.acceptances.push({ scheme, publicKey, digest, signature });
      return signature;
    },
  );
};

type Action = Promise<{ authorization: Authorization; signature: Hex }>;
let mldsaAction: Action | undefined;
let compositeAction: Action | undefined;
await step('initial-lms-action', async () => {
  const authorization = await prepare(1n);
  return { authorization, signature: lmsSign(authorization) };
});
await step('lms-authorizes-mldsa-registration', async () => {
  const authorization = await rotation(mldsaVerifier, registration.publicKey, 'ML-DSA-44', d => mldsaSign(d));
  return { authorization, signature: lmsSign(authorization, true) };
});
const mldsaActionFor = () =>
  (mldsaAction ??= prepare(2n).then(authorization => ({
    authorization,
    signature: mldsaSign(authorizationDigest(authorization)),
  })));
await step(
  'wrong-mldsa-key-rejected',
  async () => {
    const { authorization } = await mldsaActionFor();
    return { authorization, signature: mldsaSign(authorizationDigest(authorization), wrongDirectory) };
  },
  'InvalidSignature',
);
await step(
  'modified-mldsa-action-rejected',
  async () => {
    const { authorization, signature } = await mldsaActionFor();
    return { authorization, signature, sent: Object.freeze({ ...authorization, data: setNumber(20n) }) };
  },
  'InvalidSignature',
);
await step('mldsa-authorized-state-change', mldsaActionFor);
await step(
  'mldsa-replay-rejected',
  async () => {
    const { authorization: a, signature } = state.observations.find(o => o.label === 'mldsa-authorized-state-change')!;
    const authorization = {
      ...a,
      signerEpoch: BigInt(a.signerEpoch),
      value: BigInt(a.value),
      callGas: BigInt(a.callGas),
      nonce: BigInt(a.nonce),
      deadline: BigInt(a.deadline),
    };
    return { authorization, signature };
  },
  'InvalidNonce',
);
await step('mldsa-authorizes-composite', async () => {
  const authorization = await rotation(compositeVerifier, compositeKey, 'ECDSA+ML-DSA-44', d => compositeSign(d));
  return { authorization, signature: mldsaSign(authorizationDigest(authorization)) };
});
const compositeActionFor = () =>
  (compositeAction ??= prepare(3n).then(async authorization => ({
    authorization,
    signature: await compositeSign(authorizationDigest(authorization)),
  })));
await step(
  'composite-with-wrong-mldsa-rejected',
  async () => {
    const { authorization } = await compositeActionFor();
    return { authorization, signature: await compositeSign(authorizationDigest(authorization), ecdsa, wrongDirectory) };
  },
  'InvalidSignature',
);
await step(
  'composite-with-wrong-ecdsa-rejected',
  async () => {
    const { authorization } = await compositeActionFor();
    const other = privateKeyToAccount(generatePrivateKey());
    return { authorization, signature: await compositeSign(authorizationDigest(authorization), other) };
  },
  'InvalidSignature',
);
await step('composite-authorized-state-change', compositeActionFor);

const sha256 = (path: string) => createHash('sha256').update(readFileSync(path)).digest('hex');
writeFileSync(
  'evidence/mldsa-sepolia.json',
  JSON.stringify(
    {
      scope: 'Ethereum Sepolia: one account moves LMS -> ML-DSA-44 -> composite ECDSA + ML-DSA-44',
      chainId: sepolia.id,
      account,
      counter,
      lmsVerifier: LMS_VERIFIER,
      mldsaVerifier,
      compositeVerifier,
      core,
      helper,
      blob,
      keys: {
        lms: lmsKey,
        mldsa: registration.publicKey,
        wrongMldsa: wrong.publicKey,
        ecdsaSigner: ecdsa.address,
        composite: compositeKey,
      },
      registrationValidation: registration.validation,
      measuredWordGas: wordGas.toString(),
      deployments: state.deployments,
      observations: state.observations,
      acceptances: state.acceptances,
      environment: {
        sourceCommit: execFileSync('git', ['rev-parse', 'HEAD'], { encoding: 'utf8' }).trim(),
        dirty:
          execFileSync('git', ['status', '--porcelain', '--', '.', ':(exclude)evidence'], { encoding: 'utf8' }).trim()
            .length !== 0,
      },
      sourceSha256: Object.fromEntries(
        [
          'contracts/accounts/PQAccount.sol',
          'contracts/experimental/ERC7913MLDSA44Verifier.sol',
          'contracts/experimental/ERC7913CompositeVerifier.sol',
          'algorithms/mldsa44/registration.py',
          'algorithms/mldsa44/UPSTREAM.json',
          'scripts/mldsa/mldsa-key.py',
          'scripts/mldsa/mldsa-sepolia.ts',
        ].map(path => [path, sha256(path)]),
      ),
      limits: [
        'Research code; not audited. The ML-DSA registration trusts the local host that holds the KeyGen seed',
        'The Python ML-DSA signer and the ECDSA key file are development tooling, not production custody',
        'Refusals are mined transactions whose exact error was first confirmed by simulation',
      ],
    },
    (_, v) => (typeof v === 'bigint' ? v.toString() : v),
    2,
  ) + '\n',
);
console.log(`Counter is 3 after LMS, ML-DSA-44 and composite actions. Evidence: evidence/mldsa-sepolia.json`);
