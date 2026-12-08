/**
 * Records and checks one live playground run on Sepolia from public chain data only.
 *
 *   node --env-file=.env --import tsx scripts/playground/examine-run.ts <account> <createTx> <incrementTx>
 */
import assert from 'node:assert/strict';
import { readFileSync, writeFileSync } from 'node:fs';
import {
  createPublicClient,
  getAddress,
  http,
  keccak256,
  parseAbi,
  parseEventLogs,
  type Address,
  type Hex,
} from 'viem';
import { sepolia } from 'viem/chains';
import { accountAbi } from '../../src/authorization.js';

const [accountArg, createTx, incrementTx] = process.argv.slice(2) as [Address, Hex, Hex];
assert(accountArg && createTx && incrementTx, 'usage: examine-run.ts <account> <createTx> <incrementTx>');
const account = getAddress(accountArg);
const client = createPublicClient({ chain: sepolia, transport: http(process.env.SEPOLIA_RPC_URL) });
const { factory, verifier } = JSON.parse(readFileSync('evidence/playground-sepolia.json', 'utf8'));
const reference = getAddress(JSON.parse(readFileSync('evidence/sepolia.json', 'utf8')).account);
const factoryAbi = parseAbi([
  'function accountOf(bytes32) view returns (address)',
  'function counterOf(address) view returns (address)',
  'event Created(address indexed account, address indexed counter, bytes publicKey)',
]);
const counterAbi = parseAbi(['function number() view returns (uint256)', 'function account() view returns (address)']);

const checks: { check: string; passed: boolean; observed?: unknown }[] = [];
const check = (name: string, passed: boolean, observed?: unknown) => checks.push({ check: name, passed, observed });

const [created, incremented] = await Promise.all([
  client.getTransactionReceipt({ hash: createTx }),
  client.getTransactionReceipt({ hash: incrementTx }),
]);
const [event] = parseEventLogs({ abi: factoryAbi, eventName: 'Created', logs: created.logs });
check(
  'create succeeded and was sent to the factory',
  created.status === 'success' && created.to?.toLowerCase() === factory.toLowerCase(),
);
check('Created event names this account', event?.args.account === account, event?.args.account);
const counter = event.args.counter;
const key = event.args.publicKey;
const read = (address: Address, abi: readonly unknown[], functionName: string, args: unknown[] = []) =>
  client.readContract({ address, abi, functionName, args } as never) as Promise<unknown>;
const [storedKey, storedVerifier, maxValue, nonce, number, owner, accountOf, counterOf, code, referenceCode] =
  await Promise.all([
    read(account, accountAbi, 'publicKey'),
    read(account, accountAbi, 'verifier'),
    read(account, accountAbi, 'maxValue'),
    read(account, accountAbi, 'nonce'),
    read(counter, counterAbi, 'number'),
    read(counter, counterAbi, 'account'),
    read(factory, factoryAbi, 'accountOf', [keccak256(key)]),
    read(factory, factoryAbi, 'counterOf', [account]),
    client.getCode({ address: account }),
    client.getCode({ address: reference }),
  ]);
check('account holds the visitor key (LMS H5/W4)', storedKey === key && key.startsWith('0x0000000500000003'), key);
check(
  'account uses the factory-pinned LMS verifier',
  (storedVerifier as string).toLowerCase() === verifier.toLowerCase(),
);
check('account allows no ETH out', maxValue === 0n);
check('counter belongs to this account', owner === account);
check('factory records agree', accountOf === account && counterOf === counter);
check('account runtime is byte-identical to the reference PQAccount', code === referenceCode, keccak256(code!));
check(
  'increment succeeded and was sent to the account',
  incremented.status === 'success' && incremented.to?.toLowerCase() === account.toLowerCase(),
  incremented.gasUsed.toString(),
);
check('counter and nonce show exactly one increment', number === 1n && nonce === 1n, { number, nonce });

const report = {
  scope:
    'one live website playground run on Ethereum Sepolia: sponsored account creation and one browser-signed increment',
  chainId: sepolia.id,
  factory,
  verifier,
  account,
  counter,
  publicKey: key,
  sponsor: created.from,
  transactions: {
    create: { hash: createTx, block: created.blockNumber.toString(), gasUsed: created.gasUsed.toString() },
    increment: {
      hash: incrementTx,
      block: incremented.blockNumber.toString(),
      gasUsed: incremented.gasUsed.toString(),
    },
  },
  checks,
  mismatches: checks.filter(c => !c.passed).length,
  limits: [
    'The browser key was disposable and is gone; signatures are checked by the account onchain, not re-verified here',
    'Replay and changed-instruction refusals in this run were eth_call dry runs, not mined transactions',
  ],
};
writeFileSync(
  'evidence/playground-sepolia-run.json',
  JSON.stringify(report, (_, v) => (typeof v === 'bigint' ? v.toString() : v), 2) + '\n',
);
console.log(`${checks.length} checks, ${report.mismatches} mismatches. Evidence: evidence/playground-sepolia-run.json`);
process.exit(report.mismatches ? 1 : 0);
