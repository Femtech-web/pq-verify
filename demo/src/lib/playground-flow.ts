import { accountAbi, authorizationDigest, estimateCallGas, prepareAuthorization, type Authorization } from 'pq-verify';
import {
  encodeFunctionData,
  keccak256,
  parseEventLogs,
  WaitForTransactionReceiptTimeoutError,
  type Address,
  type Hex,
  type PublicClient,
  type TransactionReceipt,
} from 'viem';
import { counterAbi, factoryAbi } from './abi';
import { toWire } from './playground';

/** Pays for the two playground transactions: the sponsored relay or the visitor's wallet. */
export interface Sender {
  create(publicKey: Hex): Promise<Hex>;
  execute(authorization: Authorization, signature: Hex): Promise<Hex>;
}

export interface SponsorStatus {
  available: boolean;
  reason?: string;
}

/** Asks this site's relay whether it can pay right now. Sites without one answer "no". */
export async function sponsorStatus(): Promise<SponsorStatus> {
  try {
    const response = await fetch('/api/sponsor', { headers: { accept: 'application/json' } });
    if (!response.ok) return { available: false, reason: 'This site has no sponsor.' };
    return (await response.json()) as SponsorStatus;
  } catch {
    return { available: false, reason: 'This site has no sponsor.' };
  }
}

async function sponsored(body: object): Promise<Hex> {
  const response = await fetch('/api/sponsor', {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify(body),
  });
  const result = (await response.json().catch(() => ({}))) as { hash?: Hex; message?: string };
  if (!response.ok || !result.hash) throw new Error(result.message ?? 'The sponsor could not send this.');
  return result.hash;
}

export const sponsorSender: Sender = {
  create: publicKey => sponsored({ kind: 'create', publicKey }),
  execute: (authorization, signature) =>
    sponsored({ kind: 'execute', authorization: toWire(authorization), signature }),
};

/** Polling and waiting limits; tests shorten them. */
export const timing = { pollMs: 2_000, polls: 15, receiptTimeoutMs: 180_000 };

/** Sent, but not in a block yet. This is not a failure: check again with the same hash. */
export class StillPending extends Error {
  constructor(readonly hash: Hex) {
    super('Sepolia has not included this transaction yet. It has not failed.');
  }
}

/** Included in a block, but reverted: nothing changed. */
export class Reverted extends Error {
  constructor(readonly hash: Hex) {
    super('The transaction reverted, so nothing changed.');
  }
}

const pause = (ms: number) => new Promise(done => setTimeout(done, ms));

/**
 * Public RPCs balance across nodes that can trail by a block, so a read just after a
 * receipt may see older state. Retry until `ready` holds instead of trusting one answer.
 */
async function until<T>(read: () => Promise<T>, ready: (value: T) => boolean, what: string): Promise<T> {
  for (let attempt = 0; attempt < timing.polls; attempt++) {
    try {
      const value = await read();
      if (ready(value)) return value;
    } catch {
      // The node may not have the block yet.
    }
    await pause(timing.pollMs);
  }
  throw new Error(`Sepolia did not show ${what} in time. Try again in a moment.`);
}

async function mined(client: PublicClient, hash: Hex): Promise<TransactionReceipt> {
  let receipt: TransactionReceipt;
  try {
    receipt = await client.waitForTransactionReceipt({ hash, timeout: timing.receiptTimeoutMs });
  } catch (error) {
    if (error instanceof WaitForTransactionReceiptTimeoutError) throw new StillPending(hash);
    throw error;
  }
  if (receipt.status !== 'success') throw new Reverted(hash);
  return receipt;
}

export interface PlaygroundAccount {
  account: Address;
  counter: Address;
  /** The creating transaction, when this tab sent it. */
  transactionHash?: Hex;
}

const same = (a: string, b: string) => a.toLowerCase() === b.toLowerCase();

/**
 * Confirms onchain that `account` is the factory's standard account for exactly this key:
 * the key, the factory's verifier, no ETH allowance, and its own counter. The page never
 * uses an account that fails this, whoever created it.
 */
export async function verifyAccount(
  client: PublicClient,
  factory: Address,
  publicKey: Hex,
  { account, counter }: Pick<PlaygroundAccount, 'account' | 'counter'>,
  blockNumber?: bigint,
): Promise<void> {
  const at = blockNumber === undefined ? {} : { blockNumber };
  const read = (address: Address, abi: readonly unknown[], functionName: string, args: unknown[] = []) =>
    client.readContract({ address, abi, functionName, args, ...at } as never) as Promise<unknown>;
  const [key, verifier, maxValue, owner, factoryVerifier, counterOf, accountOf] = await until(
    () =>
      Promise.all([
        read(account, accountAbi, 'publicKey'),
        read(account, accountAbi, 'verifier'),
        read(account, accountAbi, 'maxValue'),
        read(counter, counterAbi, 'account'),
        read(factory, factoryAbi, 'verifier'),
        read(factory, factoryAbi, 'counterOf', [account]),
        read(factory, factoryAbi, 'accountOf', [keccak256(publicKey)]),
      ]),
    () => true,
    'your account',
  );
  const ok =
    same(key as Hex, publicKey) &&
    same(verifier as Address, factoryVerifier as Address) &&
    maxValue === 0n &&
    same(owner as Address, account) &&
    same(counterOf as Address, counter) &&
    same(accountOf as Address, account);
  if (!ok) throw new Error('This account is not set up for your key, so the page will not use it.');
}

/** The account the factory already made for this key, verified, or undefined if none exists. */
export async function findAccount(
  client: PublicClient,
  factory: Address,
  publicKey: Hex,
): Promise<PlaygroundAccount | undefined> {
  const account = await client.readContract({
    address: factory,
    abi: factoryAbi,
    functionName: 'accountOf',
    args: [keccak256(publicKey)],
  });
  if (BigInt(account) === 0n) return undefined;
  const counter = await client.readContract({
    address: factory,
    abi: factoryAbi,
    functionName: 'counterOf',
    args: [account],
  });
  await verifyAccount(client, factory, publicKey, { account, counter });
  return { account, counter };
}

export interface Resumable {
  /** A transaction this tab already sent: wait for it again instead of sending another. */
  pending?: Hex;
  /** Called with the hash as soon as a transaction is sent. */
  onSent?: (hash: Hex) => void;
}

/**
 * Gets this key its account. An account that already exists for the key (a slow earlier
 * transaction, or someone else's create) is verified and used, never created twice.
 */
export async function createAccount(
  client: PublicClient,
  factory: Address,
  sender: Sender,
  publicKey: Hex,
  { pending, onSent }: Resumable = {},
): Promise<PlaygroundAccount> {
  if (!pending) {
    const existing = await findAccount(client, factory, publicKey);
    if (existing) return existing;
  }
  let hash = pending;
  if (!hash) {
    try {
      hash = await sender.create(publicKey);
    } catch (error) {
      // "Already created" from a node ahead of the one that answered findAccount.
      const existing = await findAccount(client, factory, publicKey);
      if (existing) return existing;
      throw error;
    }
  }
  onSent?.(hash);
  let receipt: TransactionReceipt;
  try {
    receipt = await mined(client, hash);
  } catch (error) {
    // A racing create for the same key reverts ours but still gives the key its account.
    if (error instanceof Reverted) {
      const existing = await findAccount(client, factory, publicKey);
      if (existing) return existing;
    }
    throw error;
  }
  const [created] = parseEventLogs({ abi: factoryAbi, eventName: 'Created', logs: receipt.logs });
  if (!created || !same(created.args.publicKey, publicKey))
    throw new Error('That transaction did not create an account for this key.');
  const result = { account: created.args.account, counter: created.args.counter, transactionHash: hash };
  await verifyAccount(client, factory, publicKey, result, receipt.blockNumber);
  return result;
}

export const readCounter = (client: PublicClient, counter: Address, blockNumber?: bigint) =>
  client.readContract({
    address: counter,
    abi: counterAbi,
    functionName: 'number',
    ...(blockNumber === undefined ? {} : { blockNumber }),
  });

/**
 * Prepares "set my counter to current + 1". `nonce` is how many actions this tab has seen
 * succeed: preparing waits until the RPC agrees, so a lagging node cannot make the visitor
 * spend a one-time signature on an instruction that is already out of date.
 */
export async function prepareIncrement(client: PublicClient, created: PlaygroundAccount, nonce: bigint) {
  const current = await until(
    () => readCounter(client, created.counter),
    n => n >= nonce,
    'your latest counter',
  );
  const call = {
    target: created.counter,
    value: 0n,
    data: encodeFunctionData({ abi: counterAbi, functionName: 'setNumber', args: [current + 1n] }),
  };
  const deadline = (await client.getBlock()).timestamp + 15n * 60n;
  const authorization = await until(
    async () =>
      prepareAuthorization(client, created.account, {
        ...call,
        callGas: await estimateCallGas(client, created.account, call),
        deadline,
      }),
    a => a.nonce === nonce,
    'your account’s latest state',
  );
  return { authorization, digest: authorizationDigest(authorization), next: current + 1n };
}

/** Sends (or, with `pending`, waits again for) a signed increment and its new counter value. */
export async function sendIncrement(
  client: PublicClient,
  sender: Sender,
  created: PlaygroundAccount,
  a: Authorization,
  signature: Hex,
  next: bigint,
  { pending, onSent }: Resumable = {},
) {
  const hash = pending ?? (await sender.execute(a, signature));
  onSent?.(hash);
  const receipt = await mined(client, hash);
  await until(
    () => readCounter(client, created.counter, receipt.blockNumber),
    n => n === next,
    'the new counter value',
  );
  return receipt;
}
