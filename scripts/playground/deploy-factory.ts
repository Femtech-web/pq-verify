/**
 * Deploys PlaygroundFactory on Sepolia, pinned to the recorded LMS verifier, and writes
 * evidence/playground-sepolia.json, which the demo reads for the factory address.
 *
 *   node --env-file=.env --import tsx scripts/playground/deploy-factory.ts
 */
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { existsSync, readFileSync, writeFileSync } from 'node:fs';
import {
  createPublicClient,
  createWalletClient,
  encodeDeployData,
  getAddress,
  http,
  padHex,
  type Abi,
  type Hex,
} from 'viem';
import { privateKeyToAccount } from 'viem/accounts';
import { sepolia } from 'viem/chains';

const OUTPUT = 'evidence/playground-sepolia.json';
assert(!existsSync(OUTPUT), `${OUTPUT} exists: the factory is already deployed`);
const rpc = process.env.SEPOLIA_RPC_URL;
const key = process.env.SEPOLIA_PRIVATE_KEY?.trim();
assert(rpc && key, 'SEPOLIA_RPC_URL and SEPOLIA_PRIVATE_KEY are required');

const verifier = getAddress(JSON.parse(readFileSync('evidence/sepolia.json', 'utf8')).verifier);
const artifact = (name: string) =>
  JSON.parse(readFileSync(`out/${name}.sol/${name}.json`, 'utf8')) as {
    abi: Abi;
    bytecode: { object: Hex };
    deployedBytecode: { object: Hex; immutableReferences?: Record<string, { start: number; length: number }[]> };
  };

const client = createPublicClient({ chain: sepolia, transport: http(rpc) });
const wallet = createWalletClient({
  chain: sepolia,
  // Never resend automatically: a lost response must not become a second deployment.
  transport: http(rpc, { retryCount: 0 }),
  account: privateKeyToAccount((key.startsWith('0x') ? key : `0x${key}`) as Hex),
});
assert.equal(await client.getChainId(), sepolia.id);
assert.equal(
  await client.getCode({ address: verifier }),
  artifact('ERC7913LMSVerifier').deployedBytecode.object,
  'the recorded LMS verifier must match the current source',
);

const factory = artifact('PlaygroundFactory');
const data = encodeDeployData({ abi: factory.abi, bytecode: factory.bytecode.object, args: [verifier] });
const gas = ((await client.estimateGas({ account: wallet.account.address, data })) * 11n) / 10n;
const fees = await client.estimateFeesPerGas();
assert(fees.maxFeePerGas <= 5_000_000_000n, 'gas price above 5 gwei');
assert(gas * fees.maxFeePerGas <= 10_000_000_000_000_000n, 'deployment would cost more than 0.01 testnet ETH');
const hash = await wallet.sendTransaction({ data, gas, ...fees });
console.log(`PlaygroundFactory: sent ${hash}`);
const receipt = await client.waitForTransactionReceipt({ hash, timeout: 600_000 });
assert.equal(receipt.status, 'success');
const address = receipt.contractAddress!;

// The runtime must equal the local artifact with only the verifier immutable filled in.
const expected = Buffer.from(factory.deployedBytecode.object.slice(2), 'hex');
for (const locations of Object.values(factory.deployedBytecode.immutableReferences ?? {}))
  for (const { start } of locations) Buffer.from(padHex(verifier, { size: 32 }).slice(2), 'hex').copy(expected, start);
let code: Hex | undefined;
for (let attempt = 0; attempt < 10 && !code; attempt++) {
  code = await client.getCode({ address });
  if (!code) await new Promise(done => setTimeout(done, 3_000));
}
assert.equal(code, `0x${expected.toString('hex')}`, 'deployed runtime must match the local artifact');

writeFileSync(
  OUTPUT,
  JSON.stringify(
    {
      chainId: sepolia.id,
      factory: address,
      verifier,
      transactionHash: hash,
      blockNumber: receipt.blockNumber.toString(),
      gasUsed: receipt.gasUsed.toString(),
      sourceCommit: execFileSync('git', ['rev-parse', 'HEAD'], { encoding: 'utf8' }).trim(),
      dirty:
        execFileSync('git', ['status', '--porcelain', '--', '.', ':(exclude)evidence'], { encoding: 'utf8' }).trim()
          .length !== 0,
    },
    null,
    2,
  ) + '\n',
);
console.log(`PlaygroundFactory at ${address} (${receipt.gasUsed} gas). Evidence: ${OUTPUT}`);
