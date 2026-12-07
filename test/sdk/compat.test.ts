import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { accountAbi, authorizationDigest, type Authorization } from '../../src/index.js';

const root = resolve(import.meta.dirname, '../..');

test('digest equals the one the deployed Sepolia PQAccount accepted (known answer)', () => {
  // The live account recomputed this digest onchain and its LMS signature verified,
  // so a mismatch here means the SDK and contract encodings have diverged.
  const e = JSON.parse(readFileSync(resolve(root, 'evidence/sepolia.json'), 'utf8'));
  const a: Authorization = {
    chainId: Number(e.chainId),
    account: e.account,
    verifier: e.verifier,
    publicKey: e.publicKey,
    signerEpoch: BigInt(e.signerEpoch),
    target: e.target,
    value: BigInt(e.value),
    data: e.data,
    nonce: BigInt(e.nonce),
    deadline: BigInt(e.deadline),
  };
  assert.equal(authorizationDigest(a), e.digest);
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
