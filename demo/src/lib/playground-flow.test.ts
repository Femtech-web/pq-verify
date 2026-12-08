import type { Authorization } from 'pq-verify';
import {
  encodeAbiParameters,
  encodeEventTopics,
  getAddress,
  keccak256,
  WaitForTransactionReceiptTimeoutError,
  type Address,
  type Hex,
  type PublicClient,
  type TransactionReceipt,
} from 'viem';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { factoryAbi } from './abi';
import {
  createAccount,
  findAccount,
  Reverted,
  sendIncrement,
  StillPending,
  timing,
  type PlaygroundAccount,
  type Sender,
} from './playground-flow';

const FACTORY = '0x00000000000000000000000000000000000fac70' as Address;
const VERIFIER = '0xbc85BaeD7912ecabc44eb8c2ec1b66a61b1A4Ac4' as Address;
const ACCOUNT = getAddress('0x000000000000000000000000000000000000acc0');
const COUNTER = getAddress('0x000000000000000000000000000000000000c0c0');
const KEY = `0x0000000500000003${'ab'.repeat(48)}` as Hex;
const OTHER_KEY = `0x0000000500000003${'cd'.repeat(48)}` as Hex;
const HASH = `0x${'11'.repeat(32)}` as Hex;
const ZERO = '0x0000000000000000000000000000000000000000';

interface Model {
  accountOf: Map<Hex, Address>;
  accounts: Map<string, { publicKey: Hex; verifier: Address; maxValue: bigint; counter: Address }>;
  counters: Map<string, { account: Address; number: bigint }>;
  receipts: Map<Hex, TransactionReceipt | 'pending'>;
}

let model: Model;
let client: PublicClient;
let sender: Sender & { create: ReturnType<typeof vi.fn>; execute: ReturnType<typeof vi.fn> };

/** Puts the account the factory would build for `key` on the model chain. */
function deploy(key: Hex, change: Partial<{ verifier: Address; maxValue: bigint; publicKey: Hex }> = {}) {
  model.accountOf.set(keccak256(key), ACCOUNT);
  model.accounts.set(ACCOUNT.toLowerCase(), { publicKey: key, verifier: VERIFIER, maxValue: 0n, counter: COUNTER, ...change });
  model.counters.set(COUNTER.toLowerCase(), { account: ACCOUNT, number: 0n });
}

function receipt(status: 'success' | 'reverted', key?: Hex): TransactionReceipt {
  const logs = key
    ? [
        {
          address: FACTORY,
          topics: encodeEventTopics({ abi: factoryAbi, eventName: 'Created', args: { account: ACCOUNT, counter: COUNTER } }),
          data: encodeAbiParameters([{ type: 'bytes' }], [key]),
          blockNumber: 10n,
          logIndex: 0,
          transactionHash: HASH,
          transactionIndex: 0,
          blockHash: HASH,
          removed: false,
        },
      ]
    : [];
  return { status, logs, blockNumber: 10n, transactionHash: HASH } as unknown as TransactionReceipt;
}

beforeEach(() => {
  timing.pollMs = 0;
  timing.polls = 3;
  model = { accountOf: new Map(), accounts: new Map(), counters: new Map(), receipts: new Map() };
  client = {
    readContract: async ({ address, functionName, args }: { address: Address; functionName: string; args?: unknown[] }) => {
      const account = model.accounts.get(address.toLowerCase());
      const counter = model.counters.get(address.toLowerCase());
      switch (functionName) {
        case 'accountOf':
          return model.accountOf.get(args![0] as Hex) ?? ZERO;
        case 'counterOf':
          return model.accounts.get((args![0] as Address).toLowerCase())?.counter ?? ZERO;
        case 'verifier':
          return address === FACTORY ? VERIFIER : account!.verifier;
        case 'publicKey':
          return account!.publicKey;
        case 'maxValue':
          return account!.maxValue;
        case 'account':
          return counter!.account;
        case 'number':
          return counter!.number;
      }
      throw new Error(`unexpected read ${functionName}`);
    },
    waitForTransactionReceipt: async ({ hash }: { hash: Hex }) => {
      const found = model.receipts.get(hash);
      if (!found || found === 'pending') throw new WaitForTransactionReceiptTimeoutError({ hash });
      return found;
    },
  } as unknown as PublicClient;
  sender = { create: vi.fn(async () => HASH), execute: vi.fn(async () => HASH) };
});

describe('createAccount', () => {
  it('creates, checks onchain that the account belongs to the key, and reports the hash', async () => {
    sender.create.mockImplementation(async () => {
      deploy(KEY);
      model.receipts.set(HASH, receipt('success', KEY));
      return HASH;
    });
    const onSent = vi.fn();
    const created = await createAccount(client, FACTORY, sender, KEY, { onSent });
    expect(created).toEqual({ account: ACCOUNT, counter: COUNTER, transactionHash: HASH });
    expect(onSent).toHaveBeenCalledWith(HASH);
  });

  it('uses an account that already exists for the key instead of creating another', async () => {
    deploy(KEY);
    expect(await createAccount(client, FACTORY, sender, KEY)).toEqual({ account: ACCOUNT, counter: COUNTER });
    expect(sender.create).not.toHaveBeenCalled();
  });

  it('calls a slow deployment pending, not failed, and resumes it without sending again', async () => {
    sender.create.mockImplementation(async () => {
      model.receipts.set(HASH, 'pending');
      return HASH;
    });
    const error = await createAccount(client, FACTORY, sender, KEY).catch(e => e);
    expect(error).toBeInstanceOf(StillPending);
    expect(error.hash).toBe(HASH);
    deploy(KEY);
    model.receipts.set(HASH, receipt('success', KEY));
    expect(await createAccount(client, FACTORY, sender, KEY, { pending: HASH })).toMatchObject({ account: ACCOUNT });
    expect(sender.create).toHaveBeenCalledTimes(1);
  });

  it('uses the account a racing create made when ours reverts', async () => {
    sender.create.mockImplementation(async () => {
      deploy(KEY);
      model.receipts.set(HASH, receipt('reverted'));
      return HASH;
    });
    expect(await createAccount(client, FACTORY, sender, KEY)).toEqual({ account: ACCOUNT, counter: COUNTER });
  });

  it('reports a revert that created nothing', async () => {
    model.receipts.set(HASH, receipt('reverted'));
    await expect(createAccount(client, FACTORY, sender, KEY)).rejects.toBeInstanceOf(Reverted);
  });

  it('looks again when the send is refused because the account already exists', async () => {
    sender.create.mockImplementation(async () => {
      deploy(KEY);
      throw new Error('This key already has an account.');
    });
    expect(await createAccount(client, FACTORY, sender, KEY)).toEqual({ account: ACCOUNT, counter: COUNTER });
  });

  it('never uses an account that is not the standard one for this key', async () => {
    for (const change of [{ publicKey: OTHER_KEY }, { verifier: ACCOUNT }, { maxValue: 1n }]) {
      model.accounts.clear();
      deploy(KEY, change);
      await expect(findAccount(client, FACTORY, KEY)).rejects.toThrow('not set up for your key');
    }
  });

  it('refuses a receipt whose event is for another key', async () => {
    sender.create.mockImplementation(async () => {
      model.receipts.set(HASH, receipt('success', OTHER_KEY));
      return HASH;
    });
    await expect(createAccount(client, FACTORY, sender, KEY)).rejects.toThrow('did not create an account for this key');
  });
});

describe('sendIncrement', () => {
  const created: PlaygroundAccount = { account: ACCOUNT, counter: COUNTER };
  const a = {} as Authorization;

  beforeEach(() => deploy(KEY));

  it('waits for the counter to show the new value', async () => {
    sender.execute.mockImplementation(async () => {
      model.receipts.set(HASH, receipt('success'));
      model.counters.get(COUNTER.toLowerCase())!.number = 1n;
      return HASH;
    });
    expect((await sendIncrement(client, sender, created, a, '0x', 1n)).transactionHash).toBe(HASH);
  });

  it('calls a slow send pending and resumes without sending again', async () => {
    model.receipts.set(HASH, 'pending');
    await expect(sendIncrement(client, sender, created, a, '0x', 1n)).rejects.toBeInstanceOf(StillPending);
    model.receipts.set(HASH, receipt('success'));
    model.counters.get(COUNTER.toLowerCase())!.number = 1n;
    await sendIncrement(client, sender, created, a, '0x', 1n, { pending: HASH });
    expect(sender.execute).toHaveBeenCalledTimes(1);
  });

  it('reports a reverted send as nothing changed', async () => {
    model.receipts.set(HASH, receipt('reverted'));
    await expect(sendIncrement(client, sender, created, a, '0x', 1n)).rejects.toBeInstanceOf(Reverted);
  });
});
