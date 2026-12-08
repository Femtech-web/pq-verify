// Writes test/vectors/browser-signer/vectors.json: signatures from the demo's browser LMS
// signer for every leaf of an H5/W4 key, from fixed public seeds, so the Solidity verifier,
// the Python examiner and the Go signer (which must produce identical bytes) can check them.
//
//   node --import tsx demo/scripts/signer-fixture.ts
import { writeFileSync } from 'node:fs';
import { sha256 } from '@noble/hashes/sha2';
import { bytesToHex, keccak256, toBytes, toHex } from 'viem';
import { deriveKey, publicKeyOf, signWithLeaf } from '../src/lib/lms/lms';

const label = (text: string) => sha256(toBytes(`pq-verify browser signer fixture: ${text}`));
const seed = label('seed');
const identifier = label('identifier').slice(0, 16);
const key = deriveKey(5, 3, seed, identifier);
const publicKey = bytesToHex(publicKeyOf(key));

const cases = Array.from({ length: 32 }, (_, leaf) => {
  const message = keccak256(toHex(`instruction ${leaf}`));
  const randomizer = label(`randomizer ${leaf}`);
  const signature = signWithLeaf(key, leaf, toBytes(message), randomizer);
  return {
    label: `H5/W4 leaf ${leaf}`,
    publicKey,
    message,
    signature: bytesToHex(signature),
    valid: true,
    leaf,
    randomizer: bytesToHex(randomizer),
  };
});

const flip = (hex: string, offset: number) => {
  const bytes = toBytes(hex as `0x${string}`);
  bytes[offset] ^= 0x01;
  return bytesToHex(bytes);
};
const [first] = cases;
const otherKey = bytesToHex(publicKeyOf(deriveKey(5, 3, label('other seed'), label('identifier').slice(0, 16))));
const negatives = [
  { label: 'H5/W4 leaf 0, different message', message: keccak256(toHex('instruction 999')) },
  { label: 'H5/W4 leaf 0, changed randomizer C', signature: flip(first.signature, 8) },
  { label: 'H5/W4 leaf 0, changed one-time signature', signature: flip(first.signature, 100) },
  {
    label: 'H5/W4 leaf 0, changed Merkle path',
    signature: flip(first.signature, -1 + toBytes(first.signature).length),
  },
  { label: 'H5/W4 leaf 0, another key', publicKey: otherKey },
].map(({ label, ...change }) => {
  const { leaf: _leaf, randomizer: _randomizer, ...base } = first;
  return { ...base, label, ...change, valid: false };
});

const path = new URL('../../test/vectors/browser-signer/vectors.json', import.meta.url);
writeFileSync(
  path,
  JSON.stringify(
    {
      source: 'demo/src/lib/lms/lms.ts (browser signer), fixed public seeds from demo/scripts/signer-fixture.ts',
      seed: bytesToHex(seed),
      identifier: bytesToHex(identifier),
      cases: [...cases, ...negatives],
    },
    null,
    2,
  ) + '\n',
);
console.log(`${cases.length} valid and ${negatives.length} invalid cases for ${publicKey}`);
