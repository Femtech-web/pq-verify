import { authorizationDigest, type Authorization } from 'pq-verify';
import { encodeFunctionData } from 'viem';
import { describe, expect, it } from 'vitest';
import { counterAbi, recordedProof } from '../config';
import { parsePayload, PayloadError, PAYLOAD_KIND } from './payload';

const expected = { chainId: 11155111, account: recordedProof.account, counter: recordedProof.target };
const base: Authorization = { ...recordedProof, data: encodeFunctionData({ abi: counterAbi, functionName: 'setNumber', args: [43n] }) };

function payload(change: Partial<Authorization> = {}, extra: Record<string, unknown> = {}) {
  const a = { ...base, ...change };
  const strings = Object.fromEntries(Object.entries(a).filter(([k]) => k in base).map(([k, v]) => [k, typeof v === 'string' ? v : String(v)]));
  return JSON.stringify({ kind: PAYLOAD_KIND, version: 1, authorization: strings, signature: recordedProof.signature, digest: authorizationDigest(a), ...extra });
}

describe('parsePayload', () => {
  it('accepts an in-scope setNumber instruction and recomputes its digest', () => {
    const parsed = parsePayload(payload(), expected);
    expect(parsed.newNumber).toBe(43n);
    expect(parsed.digest).toBe(authorizationDigest(base));
    expect(parsed.leaf).toBe(1);
  });

  it('accepts the recorded Sepolia instruction with its recorded digest', () => {
    const parsed = parsePayload(payload({ data: recordedProof.data }), expected);
    expect(parsed.digest).toBe(recordedProof.digest);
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

  it('rejects a digest that does not match the instruction', () => {
    expect(() => parsePayload(payload({}, { digest: recordedProof.digest }), expected)).toThrow(/digest/);
  });

  it('rejects a truncated signature and malformed input', () => {
    expect(() => parsePayload(payload({}, { signature: recordedProof.signature.slice(0, -2) }), expected)).toThrow(/2508-byte/);
    expect(() => parsePayload('not json', expected)).toThrow(PayloadError);
    expect(() => parsePayload(JSON.stringify({ kind: 'other', version: 1 }), expected)).toThrow(/format/);
  });
});
