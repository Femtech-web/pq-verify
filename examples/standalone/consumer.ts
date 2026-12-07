import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { readFileSync, writeFileSync } from 'node:fs';
import {
  createPublicClient,
  createWalletClient,
  http,
  hashTypedData,
  encodeFunctionData,
  parseAbi,
  toFunctionSelector,
  type Abi,
  type Address,
  type Hex,
} from 'viem';
import { foundry } from 'viem/chains';
import { mnemonicToAccount } from 'viem/accounts';
import {
  ERC7913_MAGIC,
  inspectLmsKey,
  encodeSigner,
  verifyOnchain,
  supportedParameters,
} from 'pq-verify/authorization';
import { signDigest } from 'pq-verify/signer';
import * as rootEntry from 'pq-verify';

const rpcUrl = process.env.RPC_URL ?? 'http://127.0.0.1:18547';
const rpc = new URL(rpcUrl);
assert.equal(rpc.hostname, '127.0.0.1', 'This fixture is local-only');
const publicClient = createPublicClient({ chain: foundry, transport: http(rpcUrl) });
assert.equal(await publicClient.getChainId(), 31337, 'Refuse nonlocal chain ID');
// Public, disposable Anvil mnemonic only. No external funds or wallet is used.
const account = mnemonicToAccount('test test test test test test test test test test test junk');
const wallet = createWalletClient({ account, chain: foundry, transport: http(rpcUrl) });
const binary = './.bin/pq-lms';
const keyRoot = process.env.KEY_ROOT ?? './.secrets';
const trustedDirectory = `${keyRoot}/trusted`;
const untrustedDirectory = `${keyRoot}/untrusted`;
function cli(...args: string[]): Record<string, unknown> {
  return JSON.parse(execFileSync(binary, args, { encoding: 'utf8' }));
}
function publicKey(directory: string): Hex {
  const result = cli('pubkey', '--dir', directory);
  const key = result.publicKey ?? result.public_key;
  assert.equal(typeof key, 'string', `Unexpected public-key JSON keys: ${Object.keys(result)}`);
  assert.match(key as string, /^0x[0-9a-fA-F]{112}$/);
  return key as Hex;
}

assert.equal('signDigest' in rootEntry, false, 'the root entry stays platform-neutral');
const trustedKey = publicKey(trustedDirectory);
const untrustedKey = publicKey(untrustedDirectory);
assert.notEqual(trustedKey, untrustedKey);
assert.equal(inspectLmsKey(trustedKey).signatureBytes, 2508);
assert.equal(supportedParameters.developmentSigner.lmsType, 6);

type Artifact = { abi: Abi; bytecode: { object: Hex } };
const artifact = (path: string): Artifact => JSON.parse(readFileSync(path, 'utf8'));
const verifierArtifact = artifact('./out/ERC7913LMSVerifier.sol/ERC7913LMSVerifier.json');
const journalArtifact = artifact('./out/ApprovalJournal.sol/ApprovalJournal.json');
async function deploy(art: Artifact, args?: readonly unknown[]): Promise<Address> {
  const hash = await wallet.deployContract({ abi: art.abi, bytecode: art.bytecode.object, args, gas: 5_000_000n });
  const receipt = await publicClient.waitForTransactionReceipt({ hash });
  assert.equal(receipt.status, 'success');
  assert.ok(receipt.contractAddress);
  return receipt.contractAddress;
}
const verifier = await deploy(verifierArtifact);
const journal = await deploy(journalArtifact, [verifier, trustedKey]);
const otherJournal = await deploy(journalArtifact, [verifier, trustedKey]);
assert.equal(encodeSigner(verifier, trustedKey).length, 2 + (20 + 56) * 2);

const journalAbi = parseAbi([
  'function digest(uint256 number,uint256 nonce,uint256 deadline) view returns (bytes32)',
  'function setNumber(uint256 number,uint256 nonce,uint256 deadline,bytes signature)',
  'function nonce() view returns (uint256)',
  'function number() view returns (uint256)',
  'function trustedVerifier() view returns (address)',
  'function trustedKey() view returns (bytes)',
]);
assert.equal(
  (
    await publicClient.readContract({ address: journal, abi: journalAbi, functionName: 'trustedVerifier' })
  ).toLowerCase(),
  verifier.toLowerCase(),
);
assert.equal(
  await publicClient.readContract({ address: journal, abi: journalAbi, functionName: 'trustedKey' }),
  trustedKey,
);
const deadline = (await publicClient.getBlock()).timestamp + 3600n;
const message = { number: 42n, nonce: 0n, deadline };
const types = {
  SetNumber: [
    { name: 'number', type: 'uint256' },
    { name: 'nonce', type: 'uint256' },
    { name: 'deadline', type: 'uint256' },
  ],
} as const;
function actionDigest(application: Address, chainId = 31337): Hex {
  return hashTypedData({
    domain: { name: 'FreshApprovalJournal', version: '1', chainId, verifyingContract: application },
    types,
    primaryType: 'SetNumber',
    message,
  });
}
const digest = actionDigest(journal);
assert.equal(
  await publicClient.readContract({
    address: journal,
    abi: journalAbi,
    functionName: 'digest',
    args: [42n, 0n, deadline],
  }),
  digest,
);
assert.notEqual(digest, actionDigest(otherJournal));
assert.notEqual(digest, actionDigest(journal, 31338));

const signature = signDigest(binary, trustedDirectory, digest);
const wrongKeySignature = signDigest(binary, untrustedDirectory, digest);
assert.equal((signature.length - 2) / 2, 2508);
assert.equal(await verifyOnchain(publicClient, verifier, trustedKey, digest, signature), true);
assert.equal(await verifyOnchain(publicClient, verifier, untrustedKey, digest, wrongKeySignature), true);
assert.equal(await verifyOnchain(publicClient, verifier, trustedKey, digest, wrongKeySignature), false);
const verifierAbi = parseAbi(['function verify(bytes key,bytes32 hash,bytes signature) view returns (bytes4)']);
assert.equal(
  await publicClient.readContract({
    address: verifier,
    abi: verifierAbi,
    functionName: 'verify',
    args: [trustedKey, digest, signature],
  }),
  ERC7913_MAGIC,
);

const checks: Record<string, unknown>[] = [];
async function state(address: Address = journal) {
  return {
    number: await publicClient.readContract({ address, abi: journalAbi, functionName: 'number' }),
    nonce: await publicClient.readContract({ address, abi: journalAbi, functionName: 'nonce' }),
  };
}
async function expectRejected(label: string, address: Address, number: bigint, signature_: Hex, errorName: string) {
  const before = await state(address);
  const data = encodeFunctionData({
    abi: journalAbi,
    functionName: 'setNumber',
    args: [number, 0n, deadline, signature_],
  });
  let revertData: Hex | undefined;
  try {
    await publicClient.call({ account: account.address, to: address, data, gas: 1_500_000n });
    assert.fail(`${label}: eth_call unexpectedly succeeded`);
  } catch (error) {
    // viem nests the raw RPC revert bytes. Inspect the cause chain without relying on English text.
    let current = error as { data?: unknown; cause?: unknown };
    for (let depth = 0; current && depth < 10; depth++) {
      if (typeof current.data === 'string' && current.data.startsWith('0x')) revertData = current.data as Hex;
      current = current.cause as typeof current;
    }
  }
  assert.equal(
    revertData?.slice(0, 10),
    toFunctionSelector(`${errorName}()`),
    `${label}: expected specific policy rejection`,
  );
  // Force broadcast to demonstrate a mined refusal, not merely a simulation failure.
  const hash = await wallet.sendTransaction({ to: address, data, gas: 1_500_000n });
  const receipt = await publicClient.waitForTransactionReceipt({ hash });
  assert.equal(receipt.status, 'reverted', label);
  assert.deepEqual(await state(address), before, `${label}: failed call changed application state`);
  checks.push({ label, result: 'reverted', errorName, transactionHash: hash, gasUsed: receipt.gasUsed });
  console.log(`${label}: mined rejection (${errorName}), gas=${receipt.gasUsed}`);
}
await expectRejected('wrong-key', journal, 42n, wrongKeySignature, 'InvalidAuthorization');
await expectRejected('modified-instruction', journal, 43n, signature, 'InvalidAuthorization');
await expectRejected('other-application-domain', otherJournal, 42n, signature, 'InvalidAuthorization');
const wrongChainSignature = signDigest(binary, trustedDirectory, actionDigest(journal, 31338));
await expectRejected('other-chain-domain', journal, 42n, wrongChainSignature, 'InvalidAuthorization');
assert.deepEqual(await state(), { number: 0n, nonce: 0n });
const hash = await wallet.writeContract({
  address: journal,
  abi: journalAbi,
  functionName: 'setNumber',
  args: [42n, 0n, deadline, signature],
  gas: 1_500_000n,
});
const receipt = await publicClient.waitForTransactionReceipt({ hash });
assert.equal(receipt.status, 'success');
assert.deepEqual(await state(), { number: 42n, nonce: 1n });
checks.push({ label: 'authorized-state-change', result: 'success', transactionHash: hash, gasUsed: receipt.gasUsed });
console.log(`authorized-state-change: 0 -> 42, nonce 0 -> 1, gas=${receipt.gasUsed}`);
await expectRejected('replay', journal, 42n, signature, 'BadNonce');
assert.deepEqual(await state(), { number: 42n, nonce: 1n });
const result = {
  scope:
    'Fresh independent AI consumer exercise; local development only, not a human adoption study or professional audit',
  chainId: 31337,
  verifier,
  journal,
  otherJournal,
  trustedKey,
  untrustedKey,
  digest,
  deadline,
  signatureBytes: 2508,
  checks,
  finalState: await state(),
  trustedSignerStatus: cli('status', '--dir', trustedDirectory),
  untrustedSignerStatus: cli('status', '--dir', untrustedDirectory),
};
writeFileSync(
  'results.local.json',
  JSON.stringify(result, (_, value) => (typeof value === 'bigint' ? value.toString() : value), 2) + '\n',
);
console.log('PASS: independent application, public SDK and packaged signer/contracts; results.local.json written');
