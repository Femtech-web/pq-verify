#!/usr/bin/env node
// Signs "set the counter to (current + 1)" for the demo PQAccount with a local
// LMS key and prints a public payload for the demo page. Uses one one-time leaf.
// The payload holds no secret: only the instruction and its signature.
//
//   PQ_LMS_BIN=../signer/pq-lms PQ_LMS_KEY_DIR=/path/to/key npm run sign-increment > authorization.json
import { execFileSync } from 'node:child_process';
import { existsSync, readFileSync } from 'node:fs';
import { authorizationDigest, estimateCallGas, prepareAuthorization } from 'pq-verify';
import { signDigest } from 'pq-verify/signer';
import { createPublicClient, encodeFunctionData, getAddress, http, parseAbi } from 'viem';
import { sepolia } from 'viem/chains';

// Default addresses come from the recorded run of the current contracts, if there is one.
const recordPath = new URL('../../evidence/sepolia.json', import.meta.url);
const record = existsSync(recordPath) ? JSON.parse(readFileSync(recordPath, 'utf8')) : undefined;
const deployment = record?.callGas !== undefined ? record.deployment : undefined;
const env = process.env;
const binary = env.PQ_LMS_BIN;
const keyDirectory = env.PQ_LMS_KEY_DIR;
if (!binary || !keyDirectory) {
  console.error('Set PQ_LMS_BIN (the pq-lms signer) and PQ_LMS_KEY_DIR (the account key directory).');
  process.exit(2);
}
const accountAddress = env.PQ_ACCOUNT ?? deployment?.PQAccount.address;
const counterAddress = env.PQ_COUNTER ?? deployment?.ProtectedCounter.address;
if (!accountAddress || !counterAddress) {
  console.error('No recorded deployment of the current contracts: set PQ_ACCOUNT and PQ_COUNTER.');
  process.exit(2);
}
const account = getAddress(accountAddress);
const counter = getAddress(counterAddress);
const minutes = Number(env.DEADLINE_MINUTES ?? 15);
if (!Number.isInteger(minutes) || minutes < 1 || minutes > 60) throw new Error('DEADLINE_MINUTES must be 1–60');

const client = createPublicClient({
  chain: sepolia,
  transport: http(env.SEPOLIA_RPC_URL ?? 'https://ethereum-sepolia-rpc.publicnode.com'),
});
const counterAbi = parseAbi(['function number() view returns (uint256)', 'function setNumber(uint256)']);
const current = await client.readContract({ address: counter, abi: counterAbi, functionName: 'number' });
const block = await client.getBlock();
const call = {
  target: counter,
  value: 0n,
  data: encodeFunctionData({ abi: counterAbi, functionName: 'setNumber', args: [current + 1n] }),
};
const authorization = await prepareAuthorization(client, account, {
  ...call,
  // The gas the counter call is guaranteed to receive; any relayer must supply enough for it.
  callGas: await estimateCallGas(client, account, call),
  deadline: block.timestamp + BigInt(minutes * 60),
});

// Refuse before spending a leaf if this key is not the one the account trusts.
const local = JSON.parse(execFileSync(binary, ['pubkey', '--dir', keyDirectory], { encoding: 'utf8' }));
if (local.publicKey.toLowerCase() !== authorization.publicKey.toLowerCase()) {
  console.error('This key directory does not hold the key registered in the account. Nothing was signed.');
  process.exit(1);
}

const digest = authorizationDigest(authorization);
const signature = signDigest(binary, keyDirectory, digest);
console.error(
  `Signed: set the counter to ${current + 1n} (nonce ${authorization.nonce}, ` +
    `valid ${minutes} min, ${local.remainingOrdinary - 1} ordinary leaves left).`,
);

const text = value => (typeof value === 'bigint' || typeof value === 'number' ? String(value) : value);
console.log(
  JSON.stringify(
    {
      kind: 'pq-verify/pqaccount-authorization',
      version: 1,
      authorization: Object.fromEntries(Object.entries(authorization).map(([k, v]) => [k, text(v)])),
      signature,
      digest,
    },
    null,
    2,
  ),
);
