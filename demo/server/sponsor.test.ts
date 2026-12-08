import { accountAbi, type Authorization } from 'pq-verify';
import {
  BaseError,
  decodeFunctionData,
  encodeFunctionData,
  keccak256,
  parseEther,
  parseGwei,
  type Address,
  type Hex,
  type PublicClient,
  type WalletClient,
} from 'viem';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { counterAbi, factoryAbi } from '../src/lib/abi';
import { toWire } from '../src/lib/playground';
import { createRateLimiter, createSponsor, handleSponsorRequest, SponsorError, type Sponsor } from './sponsor';

const FACTORY = '0x00000000000000000000000000000000000fac70' as Address;
const ACCOUNT = '0x000000000000000000000000000000000000acc0' as Address;
const COUNTER = '0x000000000000000000000000000000000000c0c0' as Address;
const SPONSOR = '0x0000000000000000000000000000000000005905' as Address;
const NOW = 1_800_000_000n;
const KEY = `0x0000000500000003${'ab'.repeat(48)}` as Hex;

interface Chain {
  accounts: Map<Hex, Address>;
  counters: Map<Address, Address>;
  createdToday: bigint;
  counter: bigint;
  nonce: bigint;
  maxFeePerGas: bigint;
  balance: bigint;
  estimate: bigint;
  rejects: boolean;
  chainId: number;
  sponsorCode: Hex | undefined;
}

let chain: Chain;
let sent: { to: Address; data: Hex; gas: bigint }[];
let sendTransaction: ReturnType<typeof vi.fn>;
let sponsor: Sponsor;

beforeEach(() => {
  chain = {
    accounts: new Map(),
    counters: new Map([[ACCOUNT, COUNTER]]),
    createdToday: 0n,
    counter: 7n,
    nonce: 1n,
    maxFeePerGas: parseGwei('0.002'),
    balance: parseEther('0.05'),
    estimate: 500_000n,
    rejects: false,
    chainId: 11155111,
    sponsorCode: undefined,
  };
  sent = [];
  const publicClient = {
    chain: { id: 11155111 },
    readContract: async ({ functionName, args }: { functionName: string; args: unknown[] }) => {
      switch (functionName) {
        case 'accountOf':
          return chain.accounts.get(args[0] as Hex) ?? '0x0000000000000000000000000000000000000000';
        case 'counterOf':
          return (
            chain.counters.get((args[0] as Address).toLowerCase() as Address) ??
            '0x0000000000000000000000000000000000000000'
          );
        case 'createdOnDay':
          expect(args[0]).toBe(NOW / 86_400n);
          return chain.createdToday;
        case 'number':
          return chain.counter;
        case 'nonce':
          return chain.nonce;
      }
      throw new Error(`unexpected read ${functionName}`);
    },
    estimateFeesPerGas: async () => ({ maxFeePerGas: chain.maxFeePerGas, maxPriorityFeePerGas: 1n }),
    getBalance: async () => chain.balance,
    getChainId: async () => chain.chainId,
    getCode: async () => chain.sponsorCode,
    estimateGas: async () => {
      if (chain.rejects) throw new Error('execution reverted: InvalidSignature()');
      return chain.estimate;
    },
  } as unknown as PublicClient;
  sendTransaction = vi.fn(async (tx: { to: Address; data: Hex; gas: bigint }) => {
    sent.push(tx);
    return `0x${'11'.repeat(32)}` as Hex;
  });
  const walletClient = {
    account: { address: SPONSOR },
    chain: { id: 11155111 },
    sendTransaction,
  } as unknown as WalletClient;
  sponsor = createSponsor({ publicClient, walletClient, factory: FACTORY, now: () => NOW });
});

function authorization(change: Partial<Authorization> = {}): Authorization {
  return {
    chainId: 11155111,
    account: ACCOUNT,
    verifier: '0xbc85BaeD7912ecabc44eb8c2ec1b66a61b1A4Ac4',
    publicKey: KEY,
    signerEpoch: 1n,
    target: COUNTER,
    value: 0n,
    data: encodeFunctionData({ abi: counterAbi, functionName: 'setNumber', args: [chain.counter + 1n] }),
    callGas: 150_000n,
    nonce: chain.nonce,
    deadline: NOW + 900n,
    ...change,
  };
}
const signature = `0x${'cd'.repeat(2348)}` as Hex;

async function refused(action: Promise<unknown>, code: string) {
  await expect(action).rejects.toMatchObject({ code });
  expect(sent).toHaveLength(0);
}

describe('create', () => {
  it('sponsors a fresh website key, with headroom on the estimate', async () => {
    chain.estimate = 8_800_000n;
    await sponsor.create(KEY);
    expect(sent).toHaveLength(1);
    expect(sent[0].to).toBe(FACTORY);
    expect(decodeFunctionData({ abi: factoryAbi, data: sent[0].data }).args).toEqual([KEY]);
    expect(sent[0].gas).toBe(10_120_000n);
  });

  it('refuses keys that are not the website type', async () => {
    await refused(sponsor.create(`0x0000000600000003${'ab'.repeat(48)}`), 'INVALID_KEY');
    await refused(sponsor.create(`0x0000000500000004${'ab'.repeat(48)}`), 'INVALID_KEY');
    await refused(sponsor.create(`${KEY}00`), 'INVALID_KEY');
    await refused(sponsor.create('not hex'), 'INVALID_KEY');
    await refused(sponsor.create(undefined), 'INVALID_KEY');
  });

  it('refuses a key that already has an account', async () => {
    chain.accounts.set(keccak256(KEY), ACCOUNT);
    await refused(sponsor.create(KEY), 'ALREADY_CREATED');
  });

  it('stops at the daily limit', async () => {
    chain.createdToday = 100n;
    await refused(sponsor.create(KEY), 'DAILY_LIMIT');
  });

  it('stops when gas is expensive, the balance is low or the estimate is too high', async () => {
    chain.maxFeePerGas = parseGwei('0.06');
    await refused(sponsor.create(KEY), 'NETWORK_BUSY');
    chain.maxFeePerGas = parseGwei('0.002');
    chain.balance = parseEther('0.002');
    await refused(sponsor.create(KEY), 'SPONSOR_EMPTY');
    chain.balance = parseEther('0.05');
    chain.estimate = 11_000_000n;
    await refused(sponsor.create(KEY), 'TOO_EXPENSIVE');
  });
});

describe('execute', () => {
  it('relays exactly current + 1 on the account’s own counter', async () => {
    await sponsor.execute(toWire(authorization()), signature);
    expect(sent).toHaveLength(1);
    expect(sent[0].to.toLowerCase()).toBe(ACCOUNT);
    const call = decodeFunctionData({ abi: accountAbi, data: sent[0].data });
    expect(call.functionName).toBe('execute');
    expect(call.args?.[6]).toBe(signature);
  });

  it('refuses accounts the playground did not make', async () => {
    chain.counters.clear();
    await refused(sponsor.execute(toWire(authorization()), signature), 'NOT_PLAYGROUND');
  });

  it('refuses any other target, value, function or number', async () => {
    await refused(sponsor.execute(toWire(authorization({ target: FACTORY })), signature), 'NOT_ALLOWED');
    await refused(sponsor.execute(toWire(authorization({ value: 1n })), signature), 'NOT_ALLOWED');
    const skip = encodeFunctionData({ abi: counterAbi, functionName: 'setNumber', args: [chain.counter + 2n] });
    await refused(sponsor.execute(toWire(authorization({ data: skip })), signature), 'NOT_ALLOWED');
    const rotate = encodeFunctionData({ abi: accountAbi, functionName: 'rotateSigner', args: [FACTORY, KEY] });
    await refused(sponsor.execute(toWire(authorization({ data: rotate })), signature), 'NOT_ALLOWED');
    await refused(sponsor.execute(toWire(authorization({ callGas: 300_001n })), signature), 'NOT_ALLOWED');
  });

  it('refuses stale, over-limit, expired or far-future instructions', async () => {
    await refused(sponsor.execute(toWire(authorization({ nonce: 0n })), signature), 'STALE');
    chain.nonce = 5n;
    await refused(sponsor.execute(toWire(authorization()), signature), 'ACCOUNT_LIMIT');
    chain.nonce = 1n;
    await refused(sponsor.execute(toWire(authorization({ deadline: NOW })), signature), 'NOT_ALLOWED');
    await refused(sponsor.execute(toWire(authorization({ deadline: NOW + 3_601n })), signature), 'NOT_ALLOWED');
    await refused(sponsor.execute(toWire(authorization({ chainId: 1 })), signature), 'WRONG_CHAIN');
  });

  it('sends nothing when the account would reject the signature', async () => {
    chain.rejects = true;
    await refused(sponsor.execute(toWire(authorization()), signature), 'REJECTED');
  });

  it('refuses malformed input', async () => {
    await refused(sponsor.execute({ ...toWire(authorization()), extra: '1' }, signature), 'INVALID_AUTHORIZATION');
    await refused(sponsor.execute({ ...toWire(authorization()), nonce: '-1' }, signature), 'INVALID_AUTHORIZATION');
    await refused(sponsor.execute(toWire(authorization()), 'zz'), 'INVALID_SIGNATURE');
  });

  it('retries once when another request took the sponsor’s nonce', async () => {
    sendTransaction.mockRejectedValueOnce(new BaseError('nonce too low'));
    await sponsor.execute(toWire(authorization()), signature);
    expect(sendTransaction).toHaveBeenCalledTimes(2);
    expect(sent).toHaveLength(1);
  });
});

describe('HTTP handler', () => {
  const post = (body: unknown, ip = '203.0.113.1') =>
    new Request('http://x/api/sponsor', {
      method: 'POST',
      headers: { 'x-forwarded-for': ip },
      body: typeof body === 'string' ? body : JSON.stringify(body),
    });

  it('reports that sponsorship is off when not configured', async () => {
    const response = await handleSponsorRequest(new Request('http://x/api/sponsor'), undefined, () => true);
    expect(await response.json()).toMatchObject({ available: false });
  });

  it('rate-limits per action and address', async () => {
    const allow = createRateLimiter(1, 60_000, () => 0);
    expect((await handleSponsorRequest(post({ kind: 'create', publicKey: KEY }), sponsor, allow)).status).toBe(200);
    expect((await handleSponsorRequest(post({ kind: 'create', publicKey: KEY }), sponsor, allow)).status).toBe(429);
    expect(sent).toHaveLength(1);
  });

  it('maps refusals and bad requests to plain errors without internals', async () => {
    const allow = () => true;
    const bad = await handleSponsorRequest(post('{'), sponsor, allow);
    expect(bad.status).toBe(400);
    const big = await handleSponsorRequest(post('x'.repeat(20_000)), sponsor, allow);
    expect(big.status).toBe(413);
    const unknown = await handleSponsorRequest(post({ kind: 'withdraw' }), sponsor, allow);
    expect(unknown.status).toBe(400);
    const key = await handleSponsorRequest(post({ kind: 'create', publicKey: '0x00' }), sponsor, allow);
    expect(await key.json()).toEqual({ error: 'INVALID_KEY', message: 'Expected a website LMS H5/W4 public key.' });
    sendTransaction.mockRejectedValueOnce(new Error('rpc https://secret.example/key exploded'));
    const failed = await handleSponsorRequest(post({ kind: 'create', publicKey: KEY }), sponsor, allow);
    expect(failed.status).toBe(502);
    expect(await failed.text()).not.toMatch(/secret/);
  });
});

describe('rate limiter', () => {
  it('forgets requests outside the window', () => {
    let t = 0;
    const allow = createRateLimiter(2, 1_000, () => t);
    expect([allow('a'), allow('a'), allow('a'), allow('b')]).toEqual([true, true, false, true]);
    t = 1_000;
    expect(allow('a')).toBe(true);
  });
});

it('SponsorError carries an HTTP status', () => {
  expect(new SponsorError(429, 'X', 'y').status).toBe(429);
});

describe('abuse resistance', () => {
  const OTHER_ACCOUNT = '0x000000000000000000000000000000000000acc1' as Address;
  const OTHER_COUNTER = '0x000000000000000000000000000000000000c0c1' as Address;

  it('sends a repeated create once and returns the same hash', async () => {
    const first = await sponsor.create(KEY);
    const second = await sponsor.create(KEY);
    expect(second).toEqual(first);
    expect(sent).toHaveLength(1);
  });

  it('sends racing creates for one key once', async () => {
    const results = await Promise.all(Array.from({ length: 5 }, () => sponsor.create(KEY)));
    expect(new Set(results.map(r => r.hash)).size).toBe(1);
    expect(sent).toHaveLength(1);
  });

  it('sends racing copies of one signed instruction once', async () => {
    const payload = toWire(authorization());
    await Promise.all(Array.from({ length: 5 }, () => sponsor.execute(payload, signature)));
    expect(sent).toHaveLength(1);
  });

  it('forgets failures so a corrected request can go through', async () => {
    chain.rejects = true;
    await refused(sponsor.execute(toWire(authorization()), signature), 'REJECTED');
    chain.rejects = false;
    await sponsor.execute(toWire(authorization()), signature);
    expect(sent).toHaveLength(1);
  });

  it('cannot be pushed past five sponsored actions per account', async () => {
    chain.nonce = 4n;
    await sponsor.execute(toWire(authorization()), signature);
    expect(sent).toHaveLength(1);
    chain.nonce = 5n;
    await expect(sponsor.execute(toWire(authorization()), signature)).rejects.toMatchObject({ code: 'ACCOUNT_LIMIT' });
    chain.nonce = 3n;
    // Signing ahead for a future nonce does not get around the limit either.
    const ahead = toWire(authorization({ nonce: 4n, deadline: NOW + 600n }));
    await expect(sponsor.execute(ahead, signature)).rejects.toMatchObject({ code: 'STALE' });
    // An exact repeat of the instruction already sent gets its original hash, not a new send.
    expect(await sponsor.execute(toWire(authorization({ nonce: 4n })), signature)).toEqual({
      hash: `0x${'11'.repeat(32)}`,
    });
    expect(sent).toHaveLength(1);
  });

  it('refuses another playground account’s counter', async () => {
    chain.counters.set(OTHER_ACCOUNT, OTHER_COUNTER);
    await refused(sponsor.execute(toWire(authorization({ target: OTHER_COUNTER })), signature), 'NOT_ALLOWED');
  });

  it('refuses calldata that only starts with the allowed call', async () => {
    const padded = `${authorization().data}ff` as Hex;
    await refused(sponsor.execute(toWire(authorization({ data: padded })), signature), 'NOT_ALLOWED');
  });

  it('only spends from a plain, low-balance key on Sepolia', async () => {
    chain.chainId = 1;
    await refused(sponsor.create(KEY), 'WRONG_NETWORK');
    chain.chainId = 11155111;
    chain.sponsorCode = `0xef0100${'63'.repeat(20)}`;
    await refused(sponsor.create(KEY), 'SPONSOR_MISCONFIGURED');
    chain.sponsorCode = '0x';
    chain.balance = parseEther('1');
    await refused(sponsor.create(KEY), 'SPONSOR_MISCONFIGURED');
    expect(await sponsor.status()).toMatchObject({ available: false });
  });

  it('refuses oversized and non-hex signatures before any chain read', async () => {
    await refused(sponsor.execute(toWire(authorization()), `0x${'ab'.repeat(4097)}`), 'INVALID_SIGNATURE');
    await refused(sponsor.execute(toWire(authorization()), '0xzz'), 'INVALID_SIGNATURE');
    await refused(sponsor.execute(toWire(authorization()), 12), 'INVALID_SIGNATURE');
  });
});
