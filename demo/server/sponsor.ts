/**
 * Sponsored relay for the website playground. It pays Sepolia gas for two narrowly checked
 * actions and nothing else:
 *
 *   create   PlaygroundFactory.create(publicKey) for a fresh website key (LMS H5/W4).
 *   execute  A factory-made account's own counter, set to exactly its current value + 1,
 *            with no ETH, bounded gas and a signature the chain accepts in simulation.
 *
 * Its key must be a dedicated testnet key with a small balance: the worst case of abuse is
 * losing that balance. Every limit is checked before anything is sent. It never signs post-
 * quantum instructions and never sees a visitor's key.
 */
import { accountAbi, authorizationDigest, type Authorization } from 'pq-verify';
import {
  BaseError,
  createPublicClient,
  createWalletClient,
  decodeFunctionData,
  encodeFunctionData,
  getAddress,
  http,
  isAddress,
  keccak256,
  parseEther,
  parseGwei,
  type Address,
  type Hex,
  type PublicClient,
  type WalletClient,
} from 'viem';
import { privateKeyToAccount } from 'viem/accounts';
import { sepolia } from 'viem/chains';
import { counterAbi, factoryAbi } from '../src/lib/abi.js';
import { fromWire, isPlaygroundKey } from '../src/lib/playground.js';

export interface SponsorLimits {
  /** Refuse to send when the network asks more than this per gas. */
  maxFeePerGas: bigint;
  /** Stop sponsoring before the balance runs out. */
  minBalance: bigint;
  /** New accounts per UTC day, read from the factory. */
  accountsPerDay: bigint;
  /** Sponsored actions per account, read from its nonce. */
  actionsPerAccount: bigint;
  /** Largest call gas an instruction may commit to. */
  maxCallGas: bigint;
  /** Latest deadline an instruction may carry, in seconds from now. */
  maxDeadlineSeconds: bigint;
  /** Refuse to run on a key holding more than this: it must be a dedicated low-balance key. */
  maxBalance: bigint;
}

export const defaultLimits: SponsorLimits = {
  maxFeePerGas: parseGwei('0.05'),
  minBalance: parseEther('0.002'),
  accountsPerDay: 100n,
  actionsPerAccount: 5n,
  maxCallGas: 300_000n,
  maxDeadlineSeconds: 3_600n,
  maxBalance: parseEther('0.25'),
};

const GAS_CAP = { create: 12_000_000n, execute: 1_500_000n };
const SEPOLIA = 11155111;
/** How long an exact repeat of a sponsored request gets the original hash back. */
const REPEAT_WINDOW = 300n;

export class SponsorError extends Error {
  constructor(
    readonly status: number,
    readonly code: string,
    message: string,
  ) {
    super(message);
  }
}

const refuse = (code: string, message: string, status = 400) => new SponsorError(status, code, message);

export interface Sponsor {
  status(): Promise<{ available: boolean; reason?: string; factory: Address }>;
  create(publicKey: unknown): Promise<{ hash: Hex }>;
  execute(authorization: unknown, signature: unknown): Promise<{ hash: Hex }>;
}

export function createSponsor(options: {
  publicClient: PublicClient;
  walletClient: WalletClient;
  factory: Address;
  limits?: Partial<SponsorLimits>;
  now?: () => bigint;
}): Sponsor {
  const { publicClient, walletClient, factory } = options;
  const limits = { ...defaultLimits, ...options.limits };
  const now = options.now ?? (() => BigInt(Math.floor(Date.now() / 1000)));
  const sender = walletClient.account;
  if (!sender) throw new Error('The sponsor wallet needs an account');
  const read = <T>(address: Address, abi: readonly unknown[], functionName: string, args: unknown[] = []) =>
    publicClient.readContract({ address, abi, functionName, args } as never) as Promise<T>;

  /** Network, key and balance rules shared by both actions; returns the fees to pay. */
  async function affordable(gas: bigint) {
    if (walletClient.chain?.id !== SEPOLIA || (await publicClient.getChainId()) !== SEPOLIA)
      throw refuse('WRONG_NETWORK', 'The sponsor only runs on Ethereum Sepolia.', 503);
    const [fees, balance, code] = await Promise.all([
      publicClient.estimateFeesPerGas(),
      publicClient.getBalance({ address: sender!.address }),
      publicClient.getCode({ address: sender!.address }),
    ]);
    // A delegated (EIP-7702) or contract key, or one holding real funds, is not a dedicated
    // low-balance relay key; refuse to spend from it.
    if ((code && code !== '0x') || balance > limits.maxBalance)
      throw refuse('SPONSOR_MISCONFIGURED', 'The sponsor key must be a dedicated, low-balance testnet key.', 503);
    if (fees.maxFeePerGas > limits.maxFeePerGas)
      throw refuse('NETWORK_BUSY', 'Sepolia gas is too expensive to sponsor right now.', 503);
    if (balance < limits.minBalance + gas * fees.maxFeePerGas)
      throw refuse('SPONSOR_EMPTY', 'The demo sponsor is out of testnet ETH.', 503);
    return fees;
  }

  async function send(to: Address, data: Hex, estimate: bigint, cap: bigint) {
    const gas = (estimate * 115n) / 100n;
    if (gas > cap) throw refuse('TOO_EXPENSIVE', 'This action needs more gas than the sponsor allows.');
    const fees = await affordable(gas);
    try {
      return {
        hash: await walletClient.sendTransaction({
          account: sender!,
          chain: walletClient.chain,
          to,
          data,
          gas,
          ...fees,
        }),
      };
    } catch (error) {
      // Concurrent requests can race for the sponsor's nonce; one fresh attempt is safe
      // because the failed one was never accepted.
      if (!(error instanceof BaseError) || !/nonce|underpriced/i.test(error.message)) throw error;
      return {
        hash: await walletClient.sendTransaction({
          account: sender!,
          chain: walletClient.chain,
          to,
          data,
          gas,
          ...fees,
        }),
      };
    }
  }

  // Exact repeats of a request (a double click, a retry, a racing tab) share one send and get
  // the same hash. Failures are forgotten so they can be retried. Per instance only; the
  // chain itself refuses a second account for a key and a second use of a nonce.
  const recent = new Map<string, { result: Promise<{ hash: Hex }>; at: bigint }>();
  function once(key: string, work: () => Promise<{ hash: Hex }>) {
    const t = now();
    for (const [k, entry] of recent) if (t - entry.at > REPEAT_WINDOW) recent.delete(k);
    const existing = recent.get(key);
    if (existing) return existing.result;
    const result = work();
    recent.set(key, { result, at: t });
    result.catch(() => recent.delete(key));
    return result;
  }

  async function today() {
    const day = now() / 86_400n;
    return read<bigint>(factory, factoryAbi, 'createdOnDay', [day]);
  }

  async function createAccount(publicKey: Hex) {
    const existing = await read<Address>(factory, factoryAbi, 'accountOf', [keccak256(publicKey)]);
    if (BigInt(existing) !== 0n) throw refuse('ALREADY_CREATED', 'This key already has an account.', 409);
    if ((await today()) >= limits.accountsPerDay)
      throw refuse('DAILY_LIMIT', 'Today’s sponsored accounts are used up.', 429);
    const data = encodeFunctionData({ abi: factoryAbi, functionName: 'create', args: [publicKey] });
    const estimate = await publicClient.estimateGas({ account: sender!.address, to: factory, data });
    return send(factory, data, estimate, GAS_CAP.create);
  }

  async function relay(a: Authorization, signature: Hex) {
    if (a.chainId !== publicClient.chain?.id) throw refuse('WRONG_CHAIN', 'Signed for another network.');
    const counter = await read<Address>(factory, factoryAbi, 'counterOf', [a.account]);
    if (BigInt(counter) === 0n) throw refuse('NOT_PLAYGROUND', 'Only accounts made by the playground are sponsored.');
    if (a.target.toLowerCase() !== counter.toLowerCase() || a.value !== 0n)
      throw refuse('NOT_ALLOWED', 'Only this account’s own counter, with no ETH, is sponsored.');
    let next: bigint;
    try {
      const call = decodeFunctionData({ abi: counterAbi, data: a.data });
      if (call.functionName !== 'setNumber') throw new Error();
      next = call.args[0] as bigint;
    } catch {
      throw refuse('NOT_ALLOWED', 'Only “set the counter to current + 1” is sponsored.');
    }
    const [current, nonce] = await Promise.all([
      read<bigint>(counter, counterAbi, 'number'),
      read<bigint>(a.account, accountAbi, 'nonce'),
    ]);
    const exact = encodeFunctionData({ abi: counterAbi, functionName: 'setNumber', args: [current + 1n] });
    if (next !== current + 1n || a.data.toLowerCase() !== exact.toLowerCase())
      throw refuse('NOT_ALLOWED', 'Only “set the counter to current + 1” is sponsored.');
    if (a.nonce !== nonce) throw refuse('STALE', 'This instruction was already used or is out of date.', 409);
    if (nonce >= limits.actionsPerAccount)
      throw refuse('ACCOUNT_LIMIT', `Each playground account gets ${limits.actionsPerAccount} sponsored actions.`, 429);
    if (a.callGas > limits.maxCallGas) throw refuse('NOT_ALLOWED', 'The instruction commits too much gas.');
    if (a.deadline <= now() || a.deadline > now() + limits.maxDeadlineSeconds)
      throw refuse('NOT_ALLOWED', 'The instruction must expire within the hour.');
    const data = encodeFunctionData({
      abi: accountAbi,
      functionName: 'execute',
      args: [a.target, a.value, a.data, a.callGas, a.nonce, a.deadline, signature as Hex],
    });
    let estimate: bigint;
    try {
      // Also proves the signature: the account reverts unless the verifier accepts it.
      estimate = await publicClient.estimateGas({ account: sender!.address, to: a.account, data });
    } catch {
      throw refuse('REJECTED', 'The account rejected this instruction, so nothing was sent.');
    }
    return send(a.account, data, estimate, GAS_CAP.execute);
  }

  return {
    async status() {
      try {
        if ((await today()) >= limits.accountsPerDay)
          throw refuse('DAILY_LIMIT', 'Today’s sponsored accounts are used up.', 503);
        await affordable(GAS_CAP.create);
        return { available: true, factory };
      } catch (error) {
        if (error instanceof SponsorError) return { available: false, reason: error.message, factory };
        throw error;
      }
    },

    async create(publicKey) {
      if (!isPlaygroundKey(publicKey)) throw refuse('INVALID_KEY', 'Expected a website LMS H5/W4 public key.');
      return once(`create:${keccak256(publicKey)}`, () => createAccount(publicKey));
    },

    async execute(input, signature) {
      let a: Authorization;
      try {
        a = fromWire(input);
      } catch (error) {
        throw refuse('INVALID_AUTHORIZATION', error instanceof Error ? error.message : 'Invalid authorization');
      }
      if (typeof signature !== 'string' || !/^0x[0-9a-fA-F]{1,8192}$/.test(signature))
        throw refuse('INVALID_SIGNATURE', 'Expected a hex signature.');
      const key = `execute:${a.account.toLowerCase()}:${a.nonce}:${keccak256(authorizationDigest(a))}:${keccak256(signature as Hex)}`;
      return once(key, () => relay(a, signature as Hex));
    },
  };
}

/** Per-address request limits for one server instance. Best effort: instances do not share them. */
export function createRateLimiter(max: number, windowMs: number, clock = () => Date.now()) {
  const seen = new Map<string, number[]>();
  return (key: string): boolean => {
    const t = clock();
    const recent = (seen.get(key) ?? []).filter(at => t - at < windowMs);
    if (recent.length >= max) {
      seen.set(key, recent);
      return false;
    }
    recent.push(t);
    seen.set(key, recent);
    if (seen.size > 10_000) seen.delete(seen.keys().next().value!);
    return true;
  };
}

/** HTTP front for the sponsor: GET reports availability, POST {kind, ...} acts. */
export async function handleSponsorRequest(
  request: Request,
  sponsor: Sponsor | undefined,
  allow: (key: string) => boolean,
): Promise<Response> {
  const json = (body: unknown, status = 200) =>
    new Response(JSON.stringify(body), {
      status,
      headers: { 'content-type': 'application/json', 'cache-control': 'no-store' },
    });
  if (!sponsor) return json({ available: false, reason: 'Sponsorship is not configured on this deployment.' });
  try {
    if (request.method === 'GET') return json(await sponsor.status());
    if (request.method !== 'POST') return json({ error: 'METHOD', message: 'Use GET or POST.' }, 405);
    const text = await request.text();
    if (text.length > 16_384) return json({ error: 'TOO_LARGE', message: 'Request too large.' }, 413);
    const body = JSON.parse(text) as {
      kind?: string;
      publicKey?: unknown;
      authorization?: unknown;
      signature?: unknown;
    };
    const client = request.headers.get('x-forwarded-for')?.split(',')[0]?.trim() || 'unknown';
    if (!allow(`${body.kind}:${client}`))
      return json({ error: 'RATE_LIMITED', message: 'Too many requests. Try again later.' }, 429);
    if (body.kind === 'create') return json(await sponsor.create(body.publicKey));
    if (body.kind === 'execute') return json(await sponsor.execute(body.authorization, body.signature));
    return json({ error: 'UNKNOWN_ACTION', message: 'Unknown action.' }, 400);
  } catch (error) {
    if (error instanceof SponsorError) return json({ error: error.code, message: error.message }, error.status);
    if (error instanceof SyntaxError) return json({ error: 'BAD_JSON', message: 'Invalid JSON.' }, 400);
    return json({ error: 'UNAVAILABLE', message: 'The sponsor could not complete this request.' }, 502);
  }
}

/**
 * Builds the sponsor from environment variables, or returns undefined when it is not
 * configured. SPONSOR_PRIVATE_KEY is server-only and must never use a VITE_ prefix.
 * SPONSOR_MAX_FEE_GWEI optionally changes the 0.05 gwei fee ceiling.
 */
export function sponsorFromEnv(env: Record<string, string | undefined>): Sponsor | undefined {
  const key = env.SPONSOR_PRIVATE_KEY?.trim();
  const factory = env.VITE_PLAYGROUND_FACTORY?.trim();
  if (!key || !factory || !isAddress(factory)) return undefined;
  const rpc = env.SPONSOR_RPC_URL?.trim() || 'https://ethereum-sepolia-rpc.publicnode.com';
  const account = privateKeyToAccount((key.startsWith('0x') ? key : `0x${key}`) as Hex);
  return createSponsor({
    publicClient: createPublicClient({ chain: sepolia, transport: http(rpc) }),
    // Never resend automatically: a lost response must not become a second transaction.
    walletClient: createWalletClient({ account, chain: sepolia, transport: http(rpc, { retryCount: 0 }) }),
    factory: getAddress(factory),
    limits: env.SPONSOR_MAX_FEE_GWEI ? { maxFeePerGas: parseGwei(env.SPONSOR_MAX_FEE_GWEI) } : {},
  });
}
