import { createPublicClient, createWalletClient, encodeFunctionData, http, parseAbi, toHex,
  type Abi, type Address, type Hex } from 'viem';
import { privateKeyToAccount } from 'viem/accounts';
import { anvil, sepolia } from 'viem/chains';
import { execFileSync } from 'node:child_process';
import { mkdirSync, mkdtempSync, readFileSync, writeFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { accountAbi, authorizationDigest, prepareAuthorization, signDigest, verifyOnchain } from '../src/index.js';

// Report a short reason without exposing credential-bearing URLs or keys.
function safeFailure(error: unknown) {
  const details = error as { shortMessage?: string; message?: string };
  let reason = (details?.shortMessage ?? details?.message ?? 'Unknown failure').split('\n')[0];
  for (const secret of [process.env.SEPOLIA_PRIVATE_KEY, process.env.SEPOLIA_RPC_URL]) {
    if (secret) reason = reason.replaceAll(secret, '[redacted]');
  }
  reason = reason.replace(/https?:\/\/[^\s]+/g, '[RPC endpoint]');
  console.error('Demo failed: ' + reason.slice(0, 220));
  process.exit(1);
}
process.on('uncaughtException', safeFailure);
process.on('unhandledRejection', safeFailure);

const prepareOnly = process.argv.includes('--prepare-sepolia');
const live = process.argv.includes('--sepolia');
if (prepareOnly) {
  console.log(JSON.stringify({ chainId: 11155111, status: 'not-deployed', requiredEnvironment: ['SEPOLIA_RPC_URL', 'SEPOLIA_PRIVATE_KEY'],
    command: 'npm run demo:sepolia', valueTransferred: '0',
    contracts: ['ERC7913LMSVerifier', 'PQAccount(maxValue=0)', 'ProtectedCounter'],
    note: 'Use a dedicated funded testnet relayer. No keys are read and no transactions sent by this preparation command.' }, null, 2));
  process.exit(0);
}
const rpc = live ? process.env.SEPOLIA_RPC_URL : process.env.LOCAL_RPC_URL ?? 'http://127.0.0.1:8547';
if (!rpc) throw new Error('SEPOLIA_RPC_URL is required');
const rawKey = live ? process.env.SEPOLIA_PRIVATE_KEY?.trim() : '0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80';
const key = rawKey && /^[0-9a-fA-F]{64}$/.test(rawKey) ? `0x${rawKey}` : rawKey;
if (!key || !/^0x[0-9a-fA-F]{64}$/.test(key)) throw new Error('A dedicated SEPOLIA_PRIVATE_KEY is required');
// Never allow the public local-development key to send on an external chain.
if (!live && !['localhost', '127.0.0.1', '[::1]'].includes(new URL(rpc).hostname)) throw new Error('Local demo requires loopback RPC');
const chain = live ? sepolia : anvil;
const publicClient = createPublicClient({ chain, transport: http(rpc, { timeout: 15_000, retryCount: 0 }) });
if (await publicClient.getChainId() !== chain.id) throw new Error('Unexpected chainId');
const wallet = createWalletClient({ chain, transport: http(rpc, { timeout: 15_000, retryCount: 0 }), account: privateKeyToAccount(key as Hex) });
if (process.argv.includes('--status')) {
  const [balance, blockNumber, pendingNonce] = await Promise.all([publicClient.getBalance({ address: wallet.account.address }), publicClient.getBlockNumber({ cacheTime: 0 }), publicClient.getTransactionCount({ address: wallet.account.address, blockTag: 'pending' })]);
  console.log(JSON.stringify({ address: wallet.account.address, balanceWei: balance.toString(), blockNumber: blockNumber.toString(), pendingNonce }));
  process.exit(0);
}
const binary = resolve('signer/pq-lms');
mkdirSync('.secrets', { recursive: true, mode: 0o700 });
const keyDirectory = mkdtempSync(resolve('.secrets/demo-'));
const keyStart = performance.now();
const keyInfo = JSON.parse(execFileSync(binary, ['keygen', '--dir', keyDirectory], { encoding: 'utf8' })) as { publicKey: Hex };
const keyGenerationMs = performance.now() - keyStart;
const deployments: Record<string, unknown> = {};
let maximumFees = 0n;
const totalFeeBound = 20_000_000_000_000_000n; // 0.02 testnet ETH across the complete demo.
function reserveFee(gas: bigint, gasPrice: bigint) {
  maximumFees += gas * gasPrice;
  if (maximumFees > totalFeeBound) throw new Error('Demo exceeds total fee bound');
}
const artifacts = (name: string) => JSON.parse(readFileSync(`out/${name}.sol/${name}.json`, 'utf8')) as { abi: Abi; bytecode: { object: Hex }; deployedBytecode: { object: Hex } };
async function deploy(name: string, args: readonly unknown[] = []): Promise<Address> {
  const artifact = artifacts(name);
  const gasPrice = await publicClient.getGasPrice();
  const gas = await publicClient.estimateGas({ account: wallet.account.address,
    data: (await import('viem')).encodeDeployData({ abi: artifact.abi, bytecode: artifact.bytecode.object, args }) });
  // Explicit bounds prevent an unexpected estimate from consuming an unbounded testnet balance.
  if (gas > 5_000_000n || gasPrice > 100_000_000_000n) throw new Error('Deployment exceeds gas/fee safety bound');
  reserveFee(gas, gasPrice);
  const hash = await wallet.deployContract({ abi: artifact.abi, bytecode: artifact.bytecode.object, args, gas, gasPrice });
  mkdirSync('evidence', { recursive: true });
  writeFileSync('evidence/deployment-progress.json', JSON.stringify({ network: live ? 'sepolia' : 'local', contract: name, transactionHash: hash, status: 'submitted' }, null, 2) + '\n');
  console.log(`${name}: submitted ${hash}`);
  const receipt = await publicClient.waitForTransactionReceipt({ hash });
  if (receipt.status !== 'success' || !receipt.contractAddress) throw new Error(`Deployment failed: ${name}`);
  deployments[name] = { address: receipt.contractAddress, transactionHash: hash, gasUsed: receipt.gasUsed.toString(), runtimeBytes: (artifact.deployedBytecode.object.length - 2) / 2 };
  return receipt.contractAddress;
}
const verifier = await deploy('ERC7913LMSVerifier');
const account = await deploy('PQAccount', [verifier, keyInfo.publicKey, 0n]);
const target = await deploy('ProtectedCounter', [account]);
const counterAbi = parseAbi(['function setNumber(uint256)', 'function number() view returns (uint256)']);
const data = encodeFunctionData({ abi: counterAbi, functionName: 'setNumber', args: [42n] });
const latest = await publicClient.getBlock();
const a = await prepareAuthorization(publicClient, account, { target, value: 0n, data, deadline: latest.timestamp + 3600n });
const digest = authorizationDigest(a);
const contractDigest = await publicClient.readContract({ address: account, abi: accountAbi, functionName: 'authorizationDigest', args: [target, 0n, data, a.nonce, a.deadline] });
if (digest !== contractDigest) throw new Error('SDK / Solidity digest mismatch');
const signingStart = performance.now();
const signature = signDigest(binary, keyDirectory, digest);
const signingMs = performance.now() - signingStart;
if (!await verifyOnchain(publicClient, verifier, keyInfo.publicKey, digest, signature)) throw new Error('Preflight verification failed');
const getter = encodeFunctionData({ abi: counterAbi, functionName: 'number' });
const before = (await publicClient.call({ to: target, data: getter })).data;
const executeData = encodeFunctionData({ abi: accountAbi, functionName: 'execute', args: [target, 0n, data, a.nonce, a.deadline, signature] });
const estimatedGas = await publicClient.estimateGas({ account: wallet.account.address, to: account, data: executeData });
if (estimatedGas > 2_000_000n) throw new Error('Action exceeds gas bound');
const actionGasPrice = await publicClient.getGasPrice();
if (actionGasPrice > 100_000_000_000n) throw new Error('Action exceeds gas-price bound');
reserveFee(estimatedGas, actionGasPrice);
const hash = await wallet.sendTransaction({ to: account, data: executeData, gas: estimatedGas, gasPrice: actionGasPrice });
const receipt = await publicClient.waitForTransactionReceipt({ hash });
if (receipt.status !== 'success') throw new Error('Protected action failed');
const after = (await publicClient.call({ to: target, data: getter })).data;
if (after !== toHex(42, { size: 32 })) throw new Error('Target did not change to 42');
const manifest = { ...a, publicKey: keyInfo.publicKey, signature, digest, transactionHash: hash,
  expected: { getter, before, after }, deployment: deployments,
  environment: { network: live ? 'sepolia' : 'local-anvil', compiler: '0.8.28', evmVersion: 'cancun', optimizerRuns: 10000,
    sourceCommit: execFileSync('git', ['rev-parse', 'HEAD'], { encoding: 'utf8' }).trim(),
    dirty: execFileSync('git', ['status', '--porcelain'], { encoding: 'utf8' }).trim().length !== 0 },
  measurements: { keyGenerationMs, signingMs, signatureBytes: (signature.length - 2) / 2, publicKeyBytes: 56,
    fullAuthorizationGas: receipt.gasUsed, executeCalldataBytes: (executeData.length - 2) / 2,
    calldataGasEip2028: [...Buffer.from(executeData.slice(2), 'hex')].reduce((sum, byte) => sum + (byte === 0 ? 4 : 16), 0) },
};
mkdirSync('evidence', { recursive: true });
const path = live ? 'evidence/sepolia.json' : 'evidence/local.json';
writeFileSync(path, JSON.stringify(manifest, (_, value: unknown) => typeof value === 'bigint' ? value.toString() : value, 2) + '\n');
console.log(`Protected counter is 42. Evidence: ${path}`);
console.log(`Independent check: ${live ? '' : 'LOCAL_RPC_URL=http://127.0.0.1:8547 '}python3 examiner/live.py ${path} ${live ? '--require-sepolia' : '--rpc-env LOCAL_RPC_URL'} --out ${path.replace('.json', '-examined.json')}`);
