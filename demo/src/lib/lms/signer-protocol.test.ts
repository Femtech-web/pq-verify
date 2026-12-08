import { keccak256, toHex, type Hex } from 'viem';
import { describe, expect, it } from 'vitest';
import { createHandler, type Reply } from './signer-protocol';

const digest = (n: number) => keccak256(toHex(`instruction ${n}`));
const ok = (reply: Reply) => {
  if (!reply.ok) throw new Error(reply.message);
  return reply;
};

describe('signer worker protocol', () => {
  it('answers only with public values', () => {
    const handle = createHandler();
    const replies = [handle({ id: 1, type: 'generate' }), handle({ id: 2, type: 'sign', digest: digest(0) })];
    for (const reply of replies)
      for (const key of Object.keys(reply))
        expect(['id', 'ok', 'publicKey', 'signature', 'leaf', 'remaining', 'capacity']).toContain(key);
  });

  it('signs with one leaf per request, in order', () => {
    const handle = createHandler();
    expect(ok(handle({ id: 1, type: 'generate' })).remaining).toBe(32);
    const leaves = [2, 3, 4].map(id => ok(handle({ id, type: 'sign', digest: digest(id) })).leaf);
    expect(leaves).toEqual([0, 1, 2]);
  });

  it('a new key replaces and discards the old one', () => {
    const handle = createHandler();
    const first = ok(handle({ id: 1, type: 'generate' })).publicKey;
    handle({ id: 2, type: 'sign', digest: digest(0) });
    const second = ok(handle({ id: 3, type: 'generate' }));
    expect(second.publicKey).not.toBe(first);
    expect(ok(handle({ id: 4, type: 'sign', digest: digest(1) })).leaf).toBe(0);
  });

  it('refuses to sign without a key, after destroy and when given a bad digest', () => {
    const handle = createHandler();
    expect(handle({ id: 1, type: 'sign', digest: digest(0) })).toMatchObject({ ok: false, code: 'DESTROYED' });
    handle({ id: 2, type: 'generate' });
    expect(handle({ id: 3, type: 'sign', digest: '0x1234' as Hex })).toMatchObject({ ok: false });
    expect(ok(handle({ id: 4, type: 'sign', digest: digest(1) })).leaf).toBe(1);
    handle({ id: 5, type: 'destroy' });
    expect(handle({ id: 6, type: 'sign', digest: digest(2) })).toMatchObject({ ok: false, code: 'DESTROYED' });
  });

  it('stops after 32 signatures', () => {
    const handle = createHandler();
    handle({ id: 0, type: 'generate' });
    for (let n = 0; n < 32; n++) ok(handle({ id: n + 1, type: 'sign', digest: digest(n) }));
    expect(handle({ id: 99, type: 'sign', digest: digest(99) })).toMatchObject({ ok: false, code: 'EXHAUSTED' });
  });
});
