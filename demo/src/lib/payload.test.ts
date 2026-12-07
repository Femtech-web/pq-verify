import { authorizationDigest, type Authorization } from 'pq-verify';
import { encodeFunctionData, type Hex } from 'viem';
import { describe, expect, it } from 'vitest';
import { counterAbi } from '../config';
import { parsePayload, PayloadError, PAYLOAD_KIND } from './payload';

const account = '0x000000000000000000000000000000000000acc0';
const counter = '0x000000000000000000000000000000000000c0de';
const expected = { chainId: 11155111, account, counter };
const base: Authorization = {
  chainId: 11155111,
  account,
  verifier: '0x0000000000000000000000000000000000000bee',
  publicKey: `0x0000000600000003${'12'.repeat(48)}`,
  signerEpoch: 1n,
  target: counter,
  value: 0n,
  data: encodeFunctionData({ abi: counterAbi, functionName: 'setNumber', args: [43n] }),
  callGas: 100_000n,
  nonce: 2n,
  deadline: 1_800_000_000n,
};
// Parsing checks the signature's length and leaf index, not its validity (the verifier
// contract does that), so a well-formed H10/W4-sized byte string is enough here.
const signature = `0x00000001${'ab'.repeat(2504)}` as Hex;

function payload(change: Partial<Authorization> = {}, extra: Record<string, unknown> = {}) {
  const a = { ...base, ...change };
  const strings = Object.fromEntries(Object.entries(a).map(([k, v]) => [k, typeof v === 'string' ? v : String(v)]));
  return JSON.stringify({
    kind: PAYLOAD_KIND,
    version: 1,
    authorization: strings,
    signature,
    digest: authorizationDigest(a),
    ...extra,
  });
}

describe('parsePayload', () => {
  it('accepts an in-scope setNumber instruction and recomputes its digest', () => {
    const parsed = parsePayload(payload(), expected);
    expect(parsed.newNumber).toBe(43n);
    expect(parsed.authorization.callGas).toBe(100_000n);
    expect(parsed.digest).toBe(authorizationDigest(base));
    expect(parsed.leaf).toBe(1);
  });

  it.each([
    ['another chain', { chainId: 1 }, /chain 1/],
    ['another account', { account: '0x1111111111111111111111111111111111111111' }, /different account/],
    ['another target', { target: '0x2222222222222222222222222222222222222222' }, /demo counter/],
    ['a value transfer', { value: 1n }, /zero-value/],
    ['another function', { data: '0x12345678' }, /setNumber/],
  ] as const)('rejects %s', (_, change, error) => {
    expect(() => parsePayload(payload(change as Partial<Authorization>), expected)).toThrow(error);
  });

  it('rejects a digest that does not match the instruction, including a changed callGas', () => {
    expect(() =>
      parsePayload(payload({}, { digest: authorizationDigest({ ...base, callGas: 1n }) }), expected),
    ).toThrow(/digest/);
  });

  it('rejects a missing callGas, a truncated signature and malformed input', () => {
    const withoutGas = JSON.parse(payload());
    delete withoutGas.authorization.callGas;
    expect(() => parsePayload(JSON.stringify(withoutGas), expected)).toThrow(/callGas/);
    expect(() => parsePayload(payload({}, { signature: signature.slice(0, -2) }), expected)).toThrow(/2508-byte/);
    expect(() => parsePayload('not json', expected)).toThrow(PayloadError);
    expect(() => parsePayload(JSON.stringify({ kind: 'other', version: 1 }), expected)).toThrow(/format/);
  });
});
