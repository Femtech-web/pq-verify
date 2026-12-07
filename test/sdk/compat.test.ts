import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { accountAbi, authorizationDigest, type Authorization } from '../../src/index.js';

const root = resolve(import.meta.dirname, '../..');

test('digest matches the known answers the PQAccount contract reproduces', () => {
  // test/AuthorizationDigest.t.sol deploys the real contract at these addresses and asserts
  // the same two digests, so the SDK and contract encodings cannot drift apart silently.
  const base = {
    chainId: 11155111,
    account: '0x000000000000000000000000000000000000acc0',
    verifier: '0x0000000000000000000000000000000000000bee',
    publicKey: `0x0000000600000003${'12'.repeat(48)}`,
    signerEpoch: 1n,
    target: '0x000000000000000000000000000000000000c0de',
  } as const;
  const setNumber43: Authorization = {
    ...base,
    value: 0n,
    data: '0x3fb5c1cb000000000000000000000000000000000000000000000000000000000000002b',
    callGas: 200000n,
    nonce: 0n,
    deadline: 1796576496n,
  };
  const extremes: Authorization = {
    ...base,
    value: (1n << 256n) - 1n,
    data: '0x',
    callGas: (1n << 256n) - 1n,
    nonce: 7n,
    deadline: 0n,
  };
  assert.equal(authorizationDigest(setNumber43), '0xfc65ec97867fe16b6f1ff325fe2a0686afcad7b63871c40a59a64dcc66e215ce');
  assert.equal(authorizationDigest(extremes), '0x86e0b94214127e0c0bc27a33d07da52f3d3a9e2043b7a02ba0e4e783adf62cf3');
});

test('the root entry and its imports never load Node built-ins (browser-safe)', () => {
  const seen = new Set<string>();
  const visit = (file: string) => {
    if (seen.has(file)) return;
    seen.add(file);
    const source = readFileSync(file, 'utf8');
    assert.doesNotMatch(source, /from ['"]node:/, `${file} imports a Node built-in`);
    for (const [, spec] of source.matchAll(/from ['"](\.\/[^'"]+)\.js['"]/g))
      visit(resolve(dirname(file), `${spec}.ts`));
  };
  visit(resolve(root, 'src/index.ts'));
  assert.deepEqual([...seen].map(f => f.slice(root.length + 1)).sort(), [
    'src/authorization.ts',
    'src/index.ts',
    'src/migration.ts',
  ]);
});

test('accountAbi matches the compiled PQAccount (functions, errors, events)', () => {
  // Requires `forge build` (run by `make verify`).
  type Item = { type: string; name?: string; inputs?: readonly { type: string }[] };
  const signature = (i: Item) => `${i.type} ${i.name}(${(i.inputs ?? []).map(x => x.type).join(',')})`;
  const compiled = (JSON.parse(readFileSync(resolve(root, 'out/PQAccount.sol/PQAccount.json'), 'utf8')).abi as Item[])
    .filter(i => i.type !== 'receive')
    .map(signature)
    .sort();
  const sdk = (accountAbi as readonly Item[])
    .filter(i => i.type !== 'constructor')
    .map(signature)
    .sort();
  const compiledWithoutConstants = compiled.filter(
    s => !/ (CALL_TYPEHASH|domainSeparator|signerHash)\(/.test(s) && !s.startsWith('constructor'),
  );
  assert.deepEqual(sdk, compiledWithoutConstants);
});
