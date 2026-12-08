import test from 'node:test';
import assert from 'node:assert/strict';
import { encodeFunctionData, keccak256, type PublicClient } from 'viem';
import {
  accountAbi,
  assertAuthorizationCurrent,
  authorizationDigest,
  encodeSigner,
  estimateCallGas,
  inspectLmsKey,
  prepareAuthorization,
  verifyOnchain,
  type Authorization,
} from '../../src/authorization.js';
import { prepareSignerRotation, rotationAcceptanceDigest, rotationCallGas } from '../../src/migration.js';

const a: Authorization = {
  chainId: 31337,
  account: '0x1111111111111111111111111111111111111111',
  verifier: '0x2222222222222222222222222222222222222222',
  publicKey: `0x0000000600000003${'12'.repeat(48)}`,
  target: '0x3333333333333333333333333333333333333333',
  value: 0n,
  data: '0x1234',
  callGas: 200000n,
  nonce: 0n,
  deadline: 200n,
  signerEpoch: 1n,
};
function client(overrides: Record<string, unknown> = {}): PublicClient {
  return {
    chain: { id: 31337 },
    getBlockNumber: async () => 10n,
    getChainId: async () => 31337,
    getBlock: async () => ({ timestamp: 100n }),
    getCode: async () => '0x60006000',
    readContract: async ({ functionName }: { functionName: string }) =>
      ({
        verifier: a.verifier,
        publicKey: a.publicKey,
        nonce: a.nonce,
        signerEpoch: a.signerEpoch,
        maxValue: 10n,
        verify: '0x024ad318',
        ...overrides,
      })[functionName],
    ...overrides,
  } as unknown as PublicClient;
}

test('runtime input validation rejects ambiguous bytes, unsafe quantities and empty signer identities', () => {
  for (const change of [
    { data: '0x1' },
    { publicKey: '0x' },
    { value: -1n },
    { nonce: 1n << 256n },
    { signerEpoch: 0n },
    { account: '0x1234' },
  ]) {
    assert.throws(() => authorizationDigest({ ...a, ...change } as Authorization));
  }
  assert.throws(() => encodeSigner(a.verifier, '0x'));
  assert.throws(() => inspectLmsKey('0xzz'));
});

test('a configured chain mismatch and expired snapshot fail before signing', async () => {
  await assert.rejects(prepareAuthorization(client({ getChainId: async () => 1 }), a.account, a), {
    code: 'CHAIN_MISMATCH',
  });
  await assert.rejects(prepareAuthorization(client(), a.account, { ...a, deadline: 99n }), { code: 'EXPIRED' });
  await assert.rejects(prepareAuthorization(client({ chain: undefined }), a.account, a), /Configure the client chain/);
});

test('pending instructions are never silently refreshed after nonce or authority changes', async () => {
  await assert.rejects(assertAuthorizationCurrent(client({ nonce: 1n }), a), { code: 'NONCE_CHANGED' });
  await assert.rejects(assertAuthorizationCurrent(client({ signerEpoch: 2n }), a), { code: 'SIGNER_CHANGED' });
});

test('only the exact ERC7913 magic value is accepted; unavailable RPC is not a rejection verdict', async () => {
  for (const value of ['0xffffffff', '0x1626ba7e', '0x00000000'])
    assert.equal(
      await verifyOnchain(client({ verify: value }), a.verifier, a.publicKey, authorizationDigest(a), '0x00'),
      false,
    );
  await assert.rejects(
    verifyOnchain(
      client({
        readContract: async () => {
          throw new Error('transport unavailable');
        },
      }),
      a.verifier,
      a.publicKey,
      authorizationDigest(a),
      '0x00',
    ),
    /transport unavailable/,
  );
});

test('migration policy rejects an unapproved or changed verifier before requesting proof', async () => {
  let requested = false;
  const destination = { verifier: a.verifier, publicKey: a.publicKey, deadline: a.deadline };
  await assert.rejects(
    prepareSignerRotation(client(), a.account, destination, [], () => {
      requested = true;
      return '0x00';
    }),
    /owner-approved/,
  );
  await assert.rejects(
    prepareSignerRotation(
      client(),
      a.account,
      destination,
      [{ address: a.verifier, runtimeCodeHash: keccak256('0x6001') }],
      () => {
        requested = true;
        return '0x00';
      },
    ),
    /runtime differs/,
  );
  assert.equal(requested, false);
});

test('new-key proof uses a separate domain and must pass before old-key authorization is returned', async () => {
  const destination = { verifier: a.verifier, publicKey: a.publicKey, deadline: a.deadline };
  const policy = [{ address: a.verifier, runtimeCodeHash: keccak256('0x60006000') }];
  await assert.rejects(
    prepareSignerRotation(client({ verify: '0xffffffff' }), a.account, destination, policy, () => '0x00'),
    /acceptance proof/,
  );
  let challenge;
  const action = await prepareSignerRotation(client(), a.account, destination, policy, digest => {
    challenge = digest;
    return '0x00';
  });
  assert.equal(challenge, rotationAcceptanceDigest(action, destination.verifier, destination.publicKey));
  assert.notEqual(challenge, authorizationDigest(action));
  assert.equal(action.callGas, 150_000n, 'a 56-byte key rotation commits 100,000 + 2 x 25,000');
  assert.equal(rotationCallGas(a.publicKey, `0x${'00'.repeat(1312)}`), 1_125_000n);
  assert.equal(rotationCallGas(a.publicKey, `0x${'00'.repeat(1312)}`, 130_000n), 5_430_000n);
  assert.equal(
    action.data,
    encodeFunctionData({
      abi: accountAbi,
      functionName: 'rotateSigner',
      args: [destination.verifier, destination.publicKey],
    }),
  );
});

test('preparation binds entry-time action and chain policy across asynchronous RPC calls', async () => {
  const action = { target: a.target, value: a.value, data: a.data, callGas: a.callGas, deadline: a.deadline };
  const options = { expectedChainId: 31337 };
  const prepared = await prepareAuthorization(
    client({
      getBlockNumber: async () => {
        action.data = '0xabcd';
        action.value = 11n;
        action.deadline = 1n;
        options.expectedChainId = 1;
        return 10n;
      },
    }),
    a.account,
    action,
    options,
  );
  assert.equal(prepared.data, a.data);
  assert.equal(prepared.value, a.value);
  assert.equal(prepared.deadline, a.deadline);
  assert(Object.isFrozen(prepared));
});

test('current-state checks cannot be bypassed by mutating the expected nonce during RPC', async () => {
  const expected = { ...a };
  await assert.rejects(
    assertAuthorizationCurrent(
      client({
        nonce: 1n,
        getBlockNumber: async () => {
          expected.nonce = 1n;
          return 10n;
        },
      }),
      expected,
    ),
    { code: 'NONCE_CHANGED' },
  );
});

test('a migration callback cannot change which destination key is proven', async () => {
  const destination = { verifier: a.verifier, publicKey: a.publicKey, deadline: a.deadline };
  const alternativeKey = `0x0000000600000003${'34'.repeat(48)}` as const;
  const rpc = client({
    readContract: async (call: { functionName: string; args?: readonly unknown[] }) => {
      if (call.functionName === 'verify') return call.args![0] === a.publicKey ? '0x024ad318' : '0xffffffff';
      return client().readContract(call as never);
    },
  });
  const action = await prepareSignerRotation(
    rpc,
    a.account,
    destination,
    [{ address: a.verifier, runtimeCodeHash: keccak256('0x60006000') }],
    () => {
      destination.publicKey = alternativeKey;
      return '0x00';
    },
  );
  assert.equal(
    action.data,
    encodeFunctionData({ abi: accountAbi, functionName: 'rotateSigner', args: [a.verifier, a.publicKey] }),
  );
  assert(Object.isFrozen(action));
});

test('mutating owner policy during acceptance cannot approve a changed deployment', async () => {
  let changed = false;
  const policy = [{ address: a.verifier, runtimeCodeHash: keccak256('0x60006000') }];
  await assert.rejects(
    prepareSignerRotation(
      client({ getCode: async () => (changed ? '0x6001' : '0x60006000') }),
      a.account,
      { verifier: a.verifier, publicKey: a.publicKey, deadline: a.deadline },
      policy,
      () => {
        changed = true;
        policy[0].runtimeCodeHash = keccak256('0x6001');
        return '0x00';
      },
    ),
    /runtime differs/,
  );
});

test('estimateCallGas removes the transaction base cost and adds headroom plus a fixed buffer', async () => {
  let request: Record<string, unknown> | undefined;
  const mock = client({
    estimateGas: async (args: Record<string, unknown>) => {
      request = args;
      return 121_000n;
    },
  });
  const action = { target: a.target, value: 0n, data: a.data };
  assert.equal(await estimateCallGas(mock, a.account, action), 150_000n);
  assert.equal(await estimateCallGas(mock, a.account, action, 50n), 175_000n);
  assert.equal(request?.account, a.account, 'estimates as the account, the real caller of the target');
  await assert.rejects(estimateCallGas(mock, a.account, { ...action, data: '0x1' }), /canonical/);
});
