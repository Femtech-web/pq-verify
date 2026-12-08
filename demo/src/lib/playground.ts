import { validateAuthorization, type Authorization } from 'pq-verify';
import { getAddress, isHex, type Hex } from 'viem';

/** Type prefix of the website's throwaway keys: LMS H5 (type 5) with LM-OTS W4 (type 3). */
export const playgroundKeyPrefix = '0x0000000500000003';

export const isPlaygroundKey = (key: unknown): key is Hex =>
  typeof key === 'string' &&
  isHex(key) &&
  key.length === 2 + 56 * 2 &&
  key.toLowerCase().startsWith(playgroundKeyPrefix);

/** An authorization in JSON form: bigints as decimal strings. */
export type WireAuthorization = Record<keyof Authorization, string | number>;

export const toWire = (a: Authorization): WireAuthorization =>
  Object.fromEntries(
    Object.entries(a).map(([k, v]) => [k, typeof v === 'bigint' ? v.toString() : v]),
  ) as WireAuthorization;

const fields = [
  'chainId',
  'account',
  'verifier',
  'publicKey',
  'signerEpoch',
  'target',
  'value',
  'data',
  'callGas',
  'nonce',
  'deadline',
] as const;

/** Parses and validates an authorization received as JSON. Unknown or missing fields are refused. */
export function fromWire(input: unknown): Authorization {
  if (typeof input !== 'object' || input === null) throw new Error('Expected an authorization object');
  const w = input as Record<string, unknown>;
  if (Object.keys(w).length !== fields.length || !fields.every(f => f in w))
    throw new Error('Unexpected authorization fields');
  const integer = (name: string) => {
    const v = w[name];
    if (typeof v !== 'string' || !/^(0|[1-9][0-9]{0,77})$/.test(v)) throw new Error(`Invalid ${name}`);
    return BigInt(v);
  };
  const a: Authorization = {
    chainId: Number(w.chainId),
    account: getAddress(String(w.account)),
    verifier: getAddress(String(w.verifier)),
    publicKey: w.publicKey as Hex,
    signerEpoch: integer('signerEpoch'),
    target: getAddress(String(w.target)),
    value: integer('value'),
    data: w.data as Hex,
    callGas: integer('callGas'),
    nonce: integer('nonce'),
    deadline: integer('deadline'),
  };
  validateAuthorization(a);
  return a;
}
