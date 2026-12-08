import { authorizationDigest, estimateCallGas, prepareAuthorization, type Authorization } from 'pq-verify';
import { encodeFunctionData, parseEventLogs, type Address, type Hex, type TransactionReceipt } from 'viem';
import { counterAbi, factoryAbi } from './abi';
import { publicClient } from './client';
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

const pause = (ms: number) => new Promise(done => setTimeout(done, ms));

/**
 * Public RPCs balance across nodes that can trail by a block, so a read just after a
 * receipt may see older state. Retry until `ready` holds instead of trusting one answer.
 */
async function until<T>(read: () => Promise<T>, ready: (value: T) => boolean, what: string): Promise<T> {
  for (let attempt = 0; attempt < 15; attempt++) {
    try {
      const value = await read();
      if (ready(value)) return value;
    } catch {
      // The node may not have the block yet.
    }
    await pause(2_000);
  }
  throw new Error(`Sepolia did not show ${what} in time. Refresh the counter in a moment.`);
}

async function mined(hash: Hex): Promise<TransactionReceipt> {
  const receipt = await publicClient.waitForTransactionReceipt({ hash, timeout: 180_000 });
  if (receipt.status !== 'success') throw new Error('The transaction reverted, so nothing changed.');
  return receipt;
}

export interface PlaygroundAccount {
  account: Address;
  counter: Address;
  transactionHash: Hex;
  gasUsed: bigint;
}

export async function createAccount(sender: Sender, publicKey: Hex): Promise<PlaygroundAccount> {
  const receipt = await mined(await sender.create(publicKey));
  const [created] = parseEventLogs({ abi: factoryAbi, eventName: 'Created', logs: receipt.logs });
  if (!created || created.args.publicKey.toLowerCase() !== publicKey.toLowerCase())
    throw new Error('The account was not created for this key.');
  return {
    account: created.args.account,
    counter: created.args.counter,
    transactionHash: receipt.transactionHash,
    gasUsed: receipt.gasUsed,
  };
}

export const readCounter = (counter: Address) =>
  publicClient.readContract({ address: counter, abi: counterAbi, functionName: 'number' });

/**
 * Prepares "set my counter to current + 1". `nonce` is how many actions this tab has seen
 * succeed: preparing waits until the RPC agrees, so a lagging node cannot make the visitor
 * spend a one-time signature on an instruction that is already out of date.
 */
export async function prepareIncrement(created: PlaygroundAccount, nonce: bigint) {
  const current = await until(
    () => readCounter(created.counter),
    n => n >= nonce,
    'your latest counter',
  );
  const call = {
    target: created.counter,
    value: 0n,
    data: encodeFunctionData({ abi: counterAbi, functionName: 'setNumber', args: [current + 1n] }),
  };
  const deadline = (await publicClient.getBlock()).timestamp + 15n * 60n;
  const authorization = await until(
    async () =>
      prepareAuthorization(publicClient, created.account, {
        ...call,
        callGas: await estimateCallGas(publicClient, created.account, call),
        deadline,
      }),
    a => a.nonce === nonce,
    'your account’s latest state',
  );
  return { authorization, digest: authorizationDigest(authorization), next: current + 1n };
}

export async function sendIncrement(
  sender: Sender,
  created: PlaygroundAccount,
  a: Authorization,
  signature: Hex,
  next: bigint,
) {
  const receipt = await mined(await sender.execute(a, signature));
  await until(
    () => readCounter(created.counter),
    n => n === next,
    'the new counter value',
  );
  return receipt;
}
