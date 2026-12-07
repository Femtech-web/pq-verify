import test from 'node:test';
import assert from 'node:assert/strict';
import { authorizationDigest, inspectLmsKey, type Authorization } from '../../src/index.js';

const a: Authorization = {
  chainId: 11155111,
  account: '0x1111111111111111111111111111111111111111',
  verifier: '0x2222222222222222222222222222222222222222',
  publicKey: `0x0000000600000003${'12'.repeat(48)}`,
  signerEpoch: 1n,
  target: '0x3333333333333333333333333333333333333333',
  value: 0n,
  data: '0x12345678',
  callGas: 200000n,
  nonce: 0n,
  deadline: 2000000000n,
};

test('every signed authorization field changes the digest', () => {
  const changes: Partial<Authorization>[] = [
    { chainId: 1 },
    { account: a.target },
    { verifier: a.target },
    { publicKey: `0x${a.publicKey.slice(2, -2)}ff` },
    { signerEpoch: 2n },
    { target: a.account },
    { value: 1n },
    { data: '0x12345679' },
    { callGas: 200001n },
    { nonce: 1n },
    { deadline: a.deadline + 1n },
  ];
  for (const change of changes) assert.notEqual(authorizationDigest({ ...a, ...change }), authorizationDigest(a));
});

test('LMS parameter inspection checks type and canonical length', () => {
  assert.deepEqual(inspectLmsKey(a.publicKey), {
    lmsType: 6,
    lmotsType: 3,
    height: 10,
    capacity: 1024,
    publicKeyBytes: 56,
    signatureBytes: 2508,
  });
  assert.throws(() => inspectLmsKey('0x'));
  assert.throws(() => inspectLmsKey(`0x0000000a${a.publicKey.slice(10)}`));
  assert.throws(() => inspectLmsKey(`${a.publicKey}00`));
});
