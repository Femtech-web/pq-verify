import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { readFileSync, writeFileSync } from 'node:fs';
import {
  concatHex,
  createPublicClient,
  createWalletClient,
  encodeAbiParameters,
  encodeFunctionData,
  hashTypedData,
  http,
  keccak256,
  parseAbi,
  parseAbiParameters,
  toFunctionSelector,
  type Abi,
  type Address,
  type Hex,
} from 'viem';
import { mnemonicToAccount } from 'viem/accounts';
import { foundry } from 'viem/chains';
import { encodeSigner, inspectLmsKey, verifyOnchain } from 'pq-verify/authorization';
import { signDigest } from 'pq-verify/signer';

const rpcUrl = process.env.RPC_URL ?? 'http://127.0.0.1:18549';
assert.equal(new URL(rpcUrl).hostname, '127.0.0.1', 'Local-only fixture');
const client = createPublicClient({ chain: foundry, transport: http(rpcUrl) });
assert.equal(await client.getChainId(), 31337);
const account = mnemonicToAccount('test test test test test test test test test test test junk');
const wallet = createWalletClient({ account, chain: foundry, transport: http(rpcUrl) });
const keyRoot = process.env.KEY_ROOT ?? './.secrets';
const binary = './.bin/pq-lms';
const cli = (...args: string[]): Record<string, unknown> =>
  JSON.parse(execFileSync(binary, args, { encoding: 'utf8' }));
function publicKey(label: string): Hex {
  const output = cli('pubkey', '--dir', `${keyRoot}/${label}`);
  assert.equal(typeof output.publicKey, 'string');
  const key = output.publicKey as Hex;
  assert.equal(inspectLmsKey(key).signatureBytes, 2508);
  return key;
}
const trustedKey = publicKey('trusted');
const replacementKey = publicKey('replacement');
const wrongKey = publicKey('wrong');
type Artifact = { abi: Abi; bytecode: { object: Hex }; deployedBytecode: { object: Hex } };
const artifact = (name: string): Artifact =>
  JSON.parse(
    readFileSync(
      `out/${['FrameworkHarness', 'FrameworkCounter', 'ResponseVerifier'].includes(name) ? 'FrameworkHarness' : name}.sol/${name}.json`,
      'utf8',
    ),
  );
const deployments: Record<string, unknown>[] = [];
async function deploy(name: string, args?: readonly unknown[]): Promise<Address> {
  const art = artifact(name);
  const hash = await wallet.deployContract({ abi: art.abi, bytecode: art.bytecode.object, args, gas: 8_000_000n });
  const receipt = await client.waitForTransactionReceipt({ hash });
  assert.equal(receipt.status, 'success', `deploy ${name}`);
  assert.ok(receipt.contractAddress);
  if (name === 'ERC7913LMSVerifier' || name === 'ERC7913HSSVerifier') {
    assert.equal(
      await client.getCode({ address: receipt.contractAddress }),
      art.deployedBytecode.object,
      `packaged ${name} runtime`,
    );
  }
  deployments.push({ name, receipt });
  return receipt.contractAddress;
}
const verifier = await deploy('ERC7913LMSVerifier');
const hssVerifier = await deploy('ERC7913HSSVerifier');
const harness = await deploy('FrameworkHarness');
const ozAccount = await deploy('OZLMSAccount', [verifier, trustedKey]);
const otherAccount = await deploy('OZLMSAccount', [verifier, trustedKey]);
const counter = await deploy('FrameworkCounter', [ozAccount]);
const signer = encodeSigner(verifier, trustedKey);
const replacementSigner = encodeSigner(verifier, replacementKey);
const wrongSigner = encodeSigner(verifier, wrongKey);
const mode = `0x01${'00'.repeat(31)}` as Hex;
const accountAbi = parseAbi([
  'function signer() view returns (bytes)',
  'function actionNonce() view returns (uint256)',
  'function signerEpoch() view returns (uint256)',
  'function authorizationDigest(bytes32 mode,bytes executionData,uint256 callGas,uint256 nonce,uint256 deadline,uint256 epoch) view returns (bytes32)',
  'function executeAuthorized(bytes32 mode,bytes executionData,uint256 callGas,uint256 nonce,uint256 deadline,uint256 epoch,bytes signature)',
  'error InsufficientGas()',
  'function execute(bytes32 mode,bytes executionData) payable',
  'function setSigner(bytes nextSigner)',
  'function supportsExecutionMode(bytes32 mode) view returns (bool)',
]);
const counterAbi = parseAbi(['function setNumber(uint256 value)', 'function number() view returns (uint256)']);
const harnessAbi = parseAbi(['function check(bytes signer,bytes32 digest,bytes signature) view returns (bool)']);
const checker = (signer_: Hex, digest: Hex, signature: Hex) =>
  client.readContract({ address: harness, abi: harnessAbi, functionName: 'check', args: [signer_, digest, signature] });
assert.equal(await client.readContract({ address: ozAccount, abi: accountAbi, functionName: 'signer' }), signer);
assert.equal(
  await client.readContract({
    address: ozAccount,
    abi: accountAbi,
    functionName: 'supportsExecutionMode',
    args: [mode],
  }),
  true,
);
const deadline = (await client.getBlock()).timestamp + 3600n;
function batch(target: Address, callData: Hex): Hex {
  return encodeAbiParameters(parseAbiParameters('(address target,uint256 value,bytes callData)[]'), [
    [{ target, value: 0n, callData }],
  ]);
}
const setNumberBatch = (value: bigint) =>
  batch(counter, encodeFunctionData({ abi: counterAbi, functionName: 'setNumber', args: [value] }));
type Action = {
  mode: Hex;
  executionData: Hex;
  callGas: bigint;
  nonce: bigint;
  deadline: bigint;
  epoch: bigint;
  signer: Hex;
};
const types = {
  Execute: [
    { name: 'mode', type: 'bytes32' },
    { name: 'executionDataHash', type: 'bytes32' },
    { name: 'callGas', type: 'uint256' },
    { name: 'nonce', type: 'uint256' },
    { name: 'deadline', type: 'uint256' },
    { name: 'signerEpoch', type: 'uint256' },
    { name: 'signerHash', type: 'bytes32' },
  ],
} as const;
function digest(action: Action, application: Address = ozAccount, chainId = 31337): Hex {
  return hashTypedData({
    domain: { name: 'PQLMSOpenZeppelinAccount', version: '2', chainId, verifyingContract: application },
    types,
    primaryType: 'Execute',
    message: {
      mode: action.mode,
      executionDataHash: keccak256(action.executionData),
      callGas: action.callGas,
      nonce: action.nonce,
      deadline: action.deadline,
      signerEpoch: action.epoch,
      signerHash: keccak256(action.signer),
    },
  });
}
const sign = (label: string, hash: Hex) => signDigest(binary, `${keyRoot}/${label}`, hash);
const dataFor = (action: Action, signature: Hex) =>
  encodeFunctionData({
    abi: accountAbi,
    functionName: 'executeAuthorized',
    args: [action.mode, action.executionData, action.callGas, action.nonce, action.deadline, action.epoch, signature],
  });
async function state() {
  return {
    number: await client.readContract({ address: counter, abi: counterAbi, functionName: 'number' }),
    nonce: await client.readContract({ address: ozAccount, abi: accountAbi, functionName: 'actionNonce' }),
    epoch: await client.readContract({ address: ozAccount, abi: accountAbi, functionName: 'signerEpoch' }),
    signer: await client.readContract({ address: ozAccount, abi: accountAbi, functionName: 'signer' }),
  };
}
const checks: Record<string, unknown>[] = [];
async function rejected(label: string, target: Address, data: Hex, errorName?: string, gas = 2_000_000n) {
  const before = await state();
  const otherNonceBefore = await client.readContract({
    address: otherAccount,
    abi: accountAbi,
    functionName: 'actionNonce',
  });
  let reverted = false;
  let revertData: Hex | undefined;
  try {
    await client.call({ account: account.address, to: target, data, gas });
  } catch (error) {
    reverted = true;
    let current = error as { data?: unknown; cause?: unknown };
    for (let depth = 0; current && depth < 10; depth++) {
      if (typeof current.data === 'string' && current.data.startsWith('0x')) revertData = current.data as Hex;
      current = current.cause as typeof current;
    }
  }
  assert.equal(reverted, true, `${label}: simulation accepted`);
  if (errorName)
    assert.equal(revertData?.slice(0, 10), toFunctionSelector(`${errorName}()`), `${label}: unexpected policy failure`);
  const hash = await wallet.sendTransaction({ to: target, data, gas });
  const receipt = await client.waitForTransactionReceipt({ hash });
  assert.equal(receipt.status, 'reverted', label);
  assert.deepEqual(await state(), before, `${label}: failed transaction changed state`);
  assert.equal(
    await client.readContract({ address: otherAccount, abi: accountAbi, functionName: 'actionNonce' }),
    otherNonceBefore,
  );
  checks.push({ label, result: 'reverted', errorName, transactionHash: hash, gasUsed: receipt.gasUsed, receipt });
  console.log(`PASS ${label}: mined rejection, gas=${receipt.gasUsed}`);
}
async function accepted(label: string, action: Action, signature: Hex) {
  assert.equal(
    await client.readContract({
      address: ozAccount,
      abi: accountAbi,
      functionName: 'authorizationDigest',
      args: [action.mode, action.executionData, action.callGas, action.nonce, action.deadline, action.epoch],
    }),
    digest(action),
  );
  const hash = await wallet.sendTransaction({ to: ozAccount, data: dataFor(action, signature), gas: 2_000_000n });
  const receipt = await client.waitForTransactionReceipt({ hash });
  assert.equal(receipt.status, 'success', label);
  checks.push({ label, result: 'success', transactionHash: hash, gasUsed: receipt.gasUsed, receipt });
  console.log(`PASS ${label}: mined success, gas=${receipt.gasUsed}`);
}
const initial: Action = {
  mode,
  executionData: setNumberBatch(7n),
  callGas: 300_000n,
  nonce: 0n,
  deadline,
  epoch: 0n,
  signer,
};
const initialDigest = digest(initial);
const initialSignature = sign('trusted', initialDigest);
const wrongSignature = sign('wrong', initialDigest);
// RFC 8554 L=1 HSS consists of this genuine LMS signature with no child-key chain.
const hssKey = concatHex(['0x00000001', trustedKey]);
const hssSignature = concatHex(['0x00000000', initialSignature]);
assert.equal(await checker(signer, initialDigest, initialSignature), true);
assert.equal(await checker(wrongSigner, initialDigest, wrongSignature), true);
assert.equal(await checker(signer, initialDigest, wrongSignature), false);
assert.equal(await verifyOnchain(client, verifier, trustedKey, initialDigest, initialSignature), true);
assert.equal(await checker(signer, initialDigest, initialSignature.slice(0, -2) as Hex), false);
assert.equal(await checker(signer, initialDigest, `${initialSignature}00` as Hex), false);
assert.equal(await checker(signer, initialDigest, '0x'), false);
assert.equal(await checker(encodeSigner(hssVerifier, '0x01'), initialDigest, initialSignature), false);
assert.equal(await checker(encodeSigner(hssVerifier, hssKey), initialDigest, hssSignature), true);
assert.equal(
  await checker(encodeSigner(hssVerifier, concatHex(['0x00000001', wrongKey])), initialDigest, hssSignature),
  false,
);
assert.equal(await checker(encodeSigner(hssVerifier, hssKey), initialDigest, hssSignature.slice(0, -2) as Hex), false);
assert.equal(
  await checker(encodeSigner(hssVerifier, concatHex(['0x00000002', trustedKey])), initialDigest, hssSignature),
  false,
);
checks.push({ label: 'actual-oz-signature-checker-genuine-and-malformed', result: 'pass', observations: 12 });

await rejected('wrong-key', ozAccount, dataFor(initial, wrongSignature), 'InvalidAuthorization');
await rejected(
  'modified-instruction',
  ozAccount,
  dataFor({ ...initial, executionData: setNumberBatch(8n) }, initialSignature),
  'InvalidAuthorization',
);
await rejected('other-account-domain', otherAccount, dataFor(initial, initialSignature), 'InvalidAuthorization');
const chainSignature = sign('trusted', digest(initial, ozAccount, 31338));
await rejected('other-chain-domain', ozAccount, dataFor(initial, chainSignature), 'InvalidAuthorization');
await rejected(
  'malformed-signature',
  ozAccount,
  dataFor(initial, initialSignature.slice(0, -2) as Hex),
  'InvalidAuthorization',
);
await rejected(
  'unauthorized-direct-batch',
  ozAccount,
  encodeFunctionData({ abi: accountAbi, functionName: 'execute', args: [mode, initial.executionData] }),
);
await rejected(
  'unauthorized-direct-rotation',
  ozAccount,
  encodeFunctionData({ abi: accountAbi, functionName: 'setSigner', args: [replacementSigner] }),
  'OnlySelf',
);
// A relayer that underfunds the signed execution is refused before the batch runs.
await rejected('starved-relay', ozAccount, dataFor(initial, initialSignature), 'InsufficientGas', 450_000n);
await accepted('authorized-erc7821-batch', initial, initialSignature);
assert.deepEqual(await state(), { number: 7n, nonce: 1n, epoch: 0n, signer });
await rejected('replay', ozAccount, dataFor(initial, initialSignature), 'BadNonce');

// A genuine old-key signature is prepared for the post-rotation nonce before rotating.
const queued: Action = { ...initial, executionData: setNumberBatch(99n), nonce: 2n };
const queuedSignature = sign('trusted', digest(queued));
const rotation: Action = {
  ...initial,
  executionData: batch(
    ozAccount,
    encodeFunctionData({ abi: accountAbi, functionName: 'setSigner', args: [replacementSigner] }),
  ),
  nonce: 1n,
};
await accepted('authorized-signer-rotation', rotation, sign('trusted', digest(rotation)));
assert.deepEqual(await state(), { number: 7n, nonce: 2n, epoch: 1n, signer: replacementSigner });
await rejected('queued-pre-rotation-signature', ozAccount, dataFor(queued, queuedSignature), 'BadEpoch');
const afterRotation: Action = {
  ...initial,
  executionData: setNumberBatch(11n),
  nonce: 2n,
  epoch: 1n,
  signer: replacementSigner,
};
await rejected(
  'old-key-after-rotation',
  ozAccount,
  dataFor(afterRotation, sign('trusted', digest(afterRotation))),
  'InvalidAuthorization',
);
await accepted('replacement-key-erc7821-batch', afterRotation, sign('replacement', digest(afterRotation)));
assert.deepEqual(await state(), { number: 11n, nonce: 3n, epoch: 1n, signer: replacementSigner });

const sourceFiles = [
  'contracts/OZLMSAccount.sol',
  'contracts/FrameworkHarness.sol',
  'test/FrameworkBoundary.t.sol',
  'integration.ts',
  'reproduce.mjs',
  'foundry.toml',
  'node_modules/@openzeppelin/contracts/account/Account.sol',
  'node_modules/@openzeppelin/contracts/account/extensions/draft-ERC7821.sol',
  'node_modules/@openzeppelin/contracts/utils/cryptography/signers/SignerERC7913.sol',
  'node_modules/@openzeppelin/contracts/utils/cryptography/SignatureChecker.sol',
  'node_modules/pq-verify/contracts/adapters/ERC7913LMSVerifier.sol',
  'node_modules/pq-verify/contracts/adapters/ERC7913HSSVerifier.sol',
];
const sourceSha256 = Object.fromEntries(
  sourceFiles.map(path => [path, createHash('sha256').update(readFileSync(path)).digest('hex')]),
);
const evidence = {
  scope:
    'Pinned OpenZeppelin 5.5.0 Account + SignerERC7913 + ERC7821 direct-relay integration; local development, no EntryPoint/bundler/Safe validation or audit claim',
  openzeppelinVersion: JSON.parse(readFileSync('node_modules/@openzeppelin/contracts/package.json', 'utf8')).version,
  chainId: 31337,
  verifier,
  hssVerifier,
  harness,
  ozAccount,
  otherAccount,
  counter,
  trustedKey,
  replacementKey,
  wrongKey,
  signatureBytes: (initialSignature.length - 2) / 2,
  hssLevels: 1,
  hssKeyBytes: (hssKey.length - 2) / 2,
  hssSignatureBytes: (hssSignature.length - 2) / 2,
  initialDigest,
  deployments,
  checks,
  finalState: await state(),
  sourceSha256,
  trustedSignerStatus: cli('status', '--dir', `${keyRoot}/trusted`),
  replacementSignerStatus: cli('status', '--dir', `${keyRoot}/replacement`),
  wrongSignerStatus: cli('status', '--dir', `${keyRoot}/wrong`),
};
assert.equal(evidence.openzeppelinVersion, '5.5.0');
writeFileSync(
  'openzeppelin-results.json',
  JSON.stringify(evidence, (_, value) => (typeof value === 'bigint' ? value.toString() : value), 2) + '\n',
);
console.log('PASS real OpenZeppelin account/signer/executor and authorized rotation; public evidence written');
