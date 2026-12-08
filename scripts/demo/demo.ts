import {
  createPublicClient,
  createWalletClient,
  encodeFunctionData,
  http,
  parseAbi,
  toHex,
  type Abi,
  type Address,
  type Hex,
} from 'viem';
import { privateKeyToAccount } from 'viem/accounts';
import { anvil, sepolia } from 'viem/chains';
import { execFileSync } from 'node:child_process';
import { existsSync, mkdirSync, mkdtempSync, readFileSync, renameSync, writeFileSync } from 'node:fs';
import { resolve } from 'node:path';
import {
  accountAbi,
  authorizationDigest,
  estimateCallGas,
  prepareAuthorization,
  verifyOnchain,
} from '../../src/index.js';
import { signDigest } from '../../src/signing.js';

let stage = 'configuration';
// Report a short reason without exposing credential-bearing URLs or keys.
function safeFailure(error: unknown) {
  const details = error as { shortMessage?: string; message?: string };
  let reason = (details?.shortMessage ?? details?.message ?? 'Unknown failure').split('\n')[0];
  for (const secret of [process.env.SEPOLIA_PRIVATE_KEY, process.env.SEPOLIA_RPC_URL]) {
    if (secret) reason = reason.replaceAll(secret, '[redacted]');
  }
  reason = reason.replace(/https?:\/\/[^\s]+/g, '[RPC endpoint]');
  const cause = error as { details?: string; cause?: { details?: string; shortMessage?: string } };
  let extra = (cause.details ?? cause.cause?.details ?? cause.cause?.shortMessage ?? '').split('\n')[0];
  for (const secret of [process.env.SEPOLIA_PRIVATE_KEY, process.env.SEPOLIA_RPC_URL])
    if (secret) extra = extra.replaceAll(secret, '[redacted]');
  extra = extra.replace(/https?:\/\/[^\s]+/g, '[RPC endpoint]');
  console.error('Demo failed at ' + stage + ': ' + reason.slice(0, 160) + ' ' + extra.slice(0, 180));
  process.exit(1);
}
process.on('uncaughtException', safeFailure);
process.on('unhandledRejection', safeFailure);

const prepareOnly = process.argv.includes('--prepare-sepolia');
const live = process.argv.includes('--sepolia');
if (prepareOnly) {
  console.log(
    JSON.stringify(
      {
        chainId: 11155111,
        status: 'not-deployed',
        requiredEnvironment: ['SEPOLIA_RPC_URL', 'SEPOLIA_PRIVATE_KEY'],
        command: 'npm run demo:sepolia',
        valueTransferred: '0',
        contracts: ['ERC7913LMSVerifier', 'PQAccount(maxValue=0)', 'ProtectedCounter'],
        note: 'Use a dedicated funded testnet relayer. No keys are read and no transactions sent by this preparation command.',
      },
      null,
      2,
    ),
  );
  process.exit(0);
}
const rpc = live ? process.env.SEPOLIA_RPC_URL : (process.env.LOCAL_RPC_URL ?? 'http://127.0.0.1:8547');
if (!rpc) throw new Error('SEPOLIA_RPC_URL is required');
const rawKey = live
  ? process.env.SEPOLIA_PRIVATE_KEY?.trim()
  : '0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80';
const key = rawKey && /^[0-9a-fA-F]{64}$/.test(rawKey) ? `0x${rawKey}` : rawKey;
if (!key || !/^0x[0-9a-fA-F]{64}$/.test(key)) throw new Error('A dedicated SEPOLIA_PRIVATE_KEY is required');
// Never allow the public local-development key to send on an external chain.
if (!live && !['localhost', '127.0.0.1', '[::1]'].includes(new URL(rpc).hostname))
  throw new Error('Local demo requires loopback RPC');
const chain = live ? sepolia : anvil;
const publicClient = createPublicClient({ chain, transport: http(rpc, { timeout: 15_000, retryCount: 0 }) });
if ((await publicClient.getChainId()) !== chain.id) throw new Error('Unexpected chainId');
const wallet = createWalletClient({
  chain,
  transport: http(rpc, { timeout: 15_000, retryCount: 0 }),
  account: privateKeyToAccount(key as Hex),
});
if (process.argv.includes('--status')) {
  const [balance, blockNumber, pendingNonce] = await Promise.all([
    publicClient.getBalance({ address: wallet.account.address }),
    publicClient.getBlockNumber({ cacheTime: 0 }),
    publicClient.getTransactionCount({ address: wallet.account.address, blockTag: 'pending' }),
  ]);
  console.log(
    JSON.stringify({
      address: wallet.account.address,
      balanceWei: balance.toString(),
      blockNumber: blockNumber.toString(),
      pendingNonce,
      gasPriceWei: (await publicClient.getGasPrice()).toString(),
      deploymentReceipt: (await import('node:fs')).existsSync('evidence/sepolia-deployment-progress.json')
        ? await publicClient
            .getTransactionReceipt({
              hash: JSON.parse(readFileSync('evidence/sepolia-deployment-progress.json', 'utf8')).transactionHash,
            })
            .then(r => ({
              contractAddress: r.contractAddress,
              gasUsed: r.gasUsed.toString(),
              effectiveGasPrice: r.effectiveGasPrice.toString(),
              status: r.status,
            }))
        : null,
    }),
  );
  process.exit(0);
}
if (live && process.argv.includes('--replay-proof')) {
  stage = 'mined replay refusal';
  const m = JSON.parse(readFileSync('evidence/sepolia.json', 'utf8')) as {
    account: Address;
    target: Address;
    value: string;
    data: Hex;
    callGas: string;
    nonce: string;
    deadline: string;
    signature: Hex;
    minedRejections?: { name: string; transactionHash: Hex; expectedError: Hex }[];
  };
  if (m.minedRejections?.length) throw new Error('Mined replay proof already recorded');
  const input = encodeFunctionData({
    abi: accountAbi,
    functionName: 'execute',
    args: [m.target, BigInt(m.value), m.data, BigInt(m.callGas), BigInt(m.nonce), BigInt(m.deadline), m.signature],
  });
  const nonceBefore = await publicClient.readContract({ address: m.account, abi: accountAbi, functionName: 'nonce' });
  if (nonceBefore <= BigInt(m.nonce)) throw new Error('Original action has not consumed its nonce');
  const gas = 250_000n,
    fees = await publicClient.estimateFeesPerGas();
  if (gas * fees.maxFeePerGas > 1_000_000_000_000_000n)
    throw new Error('Replay proof exceeds 0.001 testnet ETH fee cap');
  const hash = await wallet.sendTransaction({ to: m.account, data: input, gas, ...fees });
  console.log('Replay submitted: ' + hash);
  const receipt = await publicClient.waitForTransactionReceipt({ hash });
  const nonceAfter = await publicClient.readContract({ address: m.account, abi: accountAbi, functionName: 'nonce' });
  if (receipt.status !== 'reverted' || nonceAfter !== nonceBefore)
    throw new Error('Replay unexpectedly changed authorization state');
  m.minedRejections = [{ name: 'replay', transactionHash: hash, expectedError: '0x756688fe' }];
  writeFileSync('evidence/sepolia.json', JSON.stringify(m, null, 2) + '\n');
  writeFileSync(
    'evidence/sepolia-replay.json',
    JSON.stringify(
      {
        transactionHash: hash,
        status: receipt.status,
        gasUsed: receipt.gasUsed.toString(),
        nonceBefore: nonceBefore.toString(),
        nonceAfter: nonceAfter.toString(),
        input,
      },
      null,
      2,
    ) + '\n',
  );
  console.log('Mined replay refused; nonce unchanged; gas ' + receipt.gasUsed);
  process.exit(0);
}
const binary = resolve('signer/pq-lms');
mkdirSync('.secrets', { recursive: true, mode: 0o700 });
interface Deployment {
  address?: Address;
  transactionHash: Hex;
  gasUsed?: string;
  runtimeBytes?: number;
}
interface RunState {
  wallet: Address;
  keyDirectory: string;
  publicKey: Hex;
  deployments: Record<string, Deployment>;
  maximumFees: string;
  actionHash?: Hex;
}
// The 0.1.0 run's state stays in .secrets/sepolia-demo.json for the Zama example.
const statePath = resolve(live ? '.secrets/sepolia-account-v2.json' : '.secrets/local-demo.json');
let state: RunState | undefined =
  live && existsSync(statePath) ? (JSON.parse(readFileSync(statePath, 'utf8')) as RunState) : undefined;
if (state && state.wallet.toLowerCase() !== wallet.account.address.toLowerCase())
  throw new Error('Saved run uses another relayer');
if (state?.actionHash) throw new Error('Action already submitted; inspect saved receipt before another live run');
const keyDirectory = state?.keyDirectory ?? mkdtempSync(resolve('.secrets/demo-'));
const keyStart = performance.now();
const keyInfo = JSON.parse(
  execFileSync(binary, [state ? 'pubkey' : 'keygen', '--dir', keyDirectory], { encoding: 'utf8' }),
) as { publicKey: Hex };
const keyGenerationMs = performance.now() - keyStart;
if (state && state.publicKey !== keyInfo.publicKey) throw new Error('Saved signer does not match keystore');
state ??= {
  wallet: wallet.account.address,
  keyDirectory,
  publicKey: keyInfo.publicKey,
  deployments: {},
  maximumFees: '0',
};
const deployments = state.deployments;
let maximumFees = BigInt(state.maximumFees);
function saveState() {
  state!.maximumFees = maximumFees.toString();
  writeFileSync(statePath + '.tmp', JSON.stringify(state, null, 2) + '\n', { mode: 0o600 });
  renameSync(statePath + '.tmp', statePath);
}
saveState();
const totalFeeBound = 20_000_000_000_000_000n; // 0.02 testnet ETH across the complete demo.
// EIP-1559 fees: at most twice the base fee plus the suggested tip, paying only base fee
// plus tip. Bidding a multiple of eth_gasPrice instead feeds back into a quiet node's
// suggestion and doubles the price with every transaction.
function reserveFee(gas: bigint, maxFeePerGas: bigint) {
  maximumFees += gas * maxFeePerGas;
  if (maximumFees > totalFeeBound) throw new Error('Demo exceeds total fee bound');
}
const artifacts = (name: string) =>
  JSON.parse(readFileSync(`out/${name}.sol/${name}.json`, 'utf8')) as {
    abi: Abi;
    bytecode: { object: Hex };
    deployedBytecode: { object: Hex };
  };
async function deploy(name: string, args: readonly unknown[] = []): Promise<Address> {
  const artifact = artifacts(name);
  const prior = deployments[name];
  if (prior?.address && prior.gasUsed) {
    if (!(await publicClient.getCode({ address: prior.address }))) throw new Error(`Recorded ${name} has no code`);
    return prior.address;
  }
  if (prior) {
    const receipt = await publicClient.waitForTransactionReceipt({ hash: prior.transactionHash });
    if (receipt.status !== 'success' || !receipt.contractAddress) throw new Error('Saved deployment failed');
    prior.address = receipt.contractAddress;
    prior.gasUsed = receipt.gasUsed.toString();
    prior.runtimeBytes = (artifact.deployedBytecode.object.length - 2) / 2;
    saveState();
    return receipt.contractAddress;
  }
  const fees = await publicClient.estimateFeesPerGas();
  const gas = await publicClient.estimateGas({
    account: wallet.account.address,
    data: (await import('viem')).encodeDeployData({ abi: artifact.abi, bytecode: artifact.bytecode.object, args }),
  });
  // Explicit bounds prevent an unexpected estimate from consuming an unbounded testnet balance.
  console.log(`${name}: estimate ${gas} gas at up to ${fees.maxFeePerGas} wei/gas`);
  if (gas > 12_000_000n || fees.maxFeePerGas > 100_000_000_000n)
    throw new Error('Deployment exceeds gas/fee safety bound');
  reserveFee(gas, fees.maxFeePerGas);
  saveState();
  const hash = await wallet.deployContract({
    abi: artifact.abi,
    bytecode: artifact.bytecode.object,
    args,
    gas,
    ...fees,
  });
  deployments[name] = { transactionHash: hash };
  saveState();
  mkdirSync('evidence', { recursive: true });
  writeFileSync(
    live ? 'evidence/sepolia-deployment-progress.json' : 'evidence/local-deployment-progress.json',
    JSON.stringify(
      { network: live ? 'sepolia' : 'local', contract: name, transactionHash: hash, status: 'submitted' },
      null,
      2,
    ) + '\n',
  );
  console.log(`${name}: submitted ${hash}`);
  const receipt = await publicClient.waitForTransactionReceipt({ hash });
  if (receipt.status !== 'success' || !receipt.contractAddress) throw new Error(`Deployment failed: ${name}`);
  deployments[name] = {
    address: receipt.contractAddress,
    transactionHash: hash,
    gasUsed: receipt.gasUsed.toString(),
    runtimeBytes: (artifact.deployedBytecode.object.length - 2) / 2,
  };
  saveState();
  return receipt.contractAddress;
}
const reusedVerifier = process.argv.find(arg => arg.startsWith('--reuse-verifier='))?.split('=')[1] as
  Address | undefined;
if (reusedVerifier) {
  // The LMS verifier is unchanged since 0.1.0, so the account can reuse that run's deployment.
  const recorded = JSON.parse(readFileSync('evidence/history/v0.1.0/sepolia.json', 'utf8')).deployment
    .ERC7913LMSVerifier as Required<Deployment>;
  if (
    recorded.address.toLowerCase() !== reusedVerifier.toLowerCase() ||
    (await publicClient.getCode({ address: reusedVerifier })) !==
      artifacts('ERC7913LMSVerifier').deployedBytecode.object
  )
    throw new Error('Reused verifier is not the recorded deployment of the current source');
  deployments.ERC7913LMSVerifier ??= recorded;
  saveState();
}
const verifier = await deploy('ERC7913LMSVerifier');
const account = await deploy('PQAccount', [verifier, keyInfo.publicKey, 0n]);
const target = await deploy('ProtectedCounter', [account]);
const counterAbi = parseAbi(['function setNumber(uint256)', 'function number() view returns (uint256)']);
const data = encodeFunctionData({ abi: counterAbi, functionName: 'setNumber', args: [42n] });
stage = 'read latest block';
const latest = await publicClient.getBlock();
stage = 'prepare authorization';
const call = { target, value: 0n, data };
const a = await prepareAuthorization(publicClient, account, {
  ...call,
  // Measured on the live chain: a first storage write costs far more where state growth is priced higher.
  callGas: await estimateCallGas(publicClient, account, call),
  deadline: latest.timestamp + 3600n,
});
const digest = authorizationDigest(a);
stage = 'compare digest';
const contractDigest = await publicClient.readContract({
  address: account,
  abi: accountAbi,
  functionName: 'authorizationDigest',
  args: [target, 0n, data, a.callGas, a.nonce, a.deadline],
});
if (digest !== contractDigest) throw new Error('SDK / Solidity digest mismatch');
const signingStart = performance.now();
const signature = signDigest(binary, keyDirectory, digest);
const signingMs = performance.now() - signingStart;
stage = 'verify signature';
if (!(await verifyOnchain(publicClient, verifier, keyInfo.publicKey, digest, signature)))
  throw new Error('Preflight verification failed');
const getter = encodeFunctionData({ abi: counterAbi, functionName: 'number' });
stage = 'read target before';
const before = (await publicClient.call({ to: target, data: getter })).data;
const executeData = encodeFunctionData({
  abi: accountAbi,
  functionName: 'execute',
  args: [target, 0n, data, a.callGas, a.nonce, a.deadline, signature],
});
stage = 'estimate action';
const estimatedGas = await publicClient.estimateGas({
  account: wallet.account.address,
  to: account,
  data: executeData,
});
if (estimatedGas > 2_000_000n) throw new Error(`Action estimate ${estimatedGas} exceeds gas bound`);
const actionFees = await publicClient.estimateFeesPerGas();
if (actionFees.maxFeePerGas > 100_000_000_000n) throw new Error('Action exceeds gas-price bound');
reserveFee(estimatedGas, actionFees.maxFeePerGas);
stage = 'send action';
const hash = await wallet.sendTransaction({
  to: account,
  data: executeData,
  gas: estimatedGas,
  ...actionFees,
});
state.actionHash = hash;
saveState();
const receipt = await publicClient.waitForTransactionReceipt({ hash });
if (receipt.status !== 'success') throw new Error('Protected action failed');
const after = (await publicClient.call({ to: target, data: getter })).data;
if (after !== toHex(42, { size: 32 })) throw new Error('Target did not change to 42');
const manifest = {
  ...a,
  publicKey: keyInfo.publicKey,
  signature,
  digest,
  transactionHash: hash,
  expected: { getter, before, after },
  deployment: deployments,
  environment: {
    network: live ? 'sepolia' : 'local-anvil',
    compiler: '0.8.28',
    evmVersion: 'cancun',
    optimizerRuns: 10000,
    sourceCommit: execFileSync('git', ['rev-parse', 'HEAD'], { encoding: 'utf8' }).trim(),
    dirty:
      execFileSync('git', ['status', '--porcelain', '--', '.', ':(exclude)evidence'], { encoding: 'utf8' }).trim()
        .length !== 0,
  },
  measurements: {
    keyPreparationMs: keyGenerationMs,
    signingMs,
    signatureBytes: (signature.length - 2) / 2,
    publicKeyBytes: 56,
    fullAuthorizationGas: receipt.gasUsed,
    executeCalldataBytes: (executeData.length - 2) / 2,
    calldataGasEip2028: [...Buffer.from(executeData.slice(2), 'hex')].reduce(
      (sum, byte) => sum + (byte === 0 ? 4 : 16),
      0,
    ),
  },
};
mkdirSync('evidence', { recursive: true });
const path = live ? 'evidence/sepolia.json' : 'evidence/local.json';
writeFileSync(
  path,
  JSON.stringify(manifest, (_, value: unknown) => (typeof value === 'bigint' ? value.toString() : value), 2) + '\n',
);
console.log(`Protected counter is 42. Evidence: ${path}`);
console.log(
  `Independent check: python3 examiner/live.py ${path} ${live ? '--require-sepolia' : '--rpc-env LOCAL_RPC_URL'} --out ${path.replace('.json', '-examined.json')}`,
);

if (!live) console.log('Use the same LOCAL_RPC_URL when running the examiner separately.');
