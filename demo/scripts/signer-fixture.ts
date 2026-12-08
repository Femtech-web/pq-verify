// Writes test/vectors/browser-signer/vectors.json: signatures from the demo's browser LMS
// signer, from fixed public seeds, for the Solidity verifier and the Python examiner to check.
//
//   node --import tsx demo/scripts/signer-fixture.ts
import { writeFileSync } from 'node:fs';
import { sha256 } from '@noble/hashes/sha2';
import { bytesToHex, keccak256, toBytes, toHex } from 'viem';
import { deriveKey, publicKeyOf, signWithLeaf } from '../src/lib/lms/lms';

const label = (text: string) => sha256(toBytes(`pq-verify browser signer fixture: ${text}`));
const key = deriveKey(5, 3, label('seed'), label('identifier').slice(0, 16));
const publicKey = bytesToHex(publicKeyOf(key));

const cases = [0, 1, 16, 31].map(leaf => {
  const message = keccak256(toHex(`instruction ${leaf}`));
  const signature = signWithLeaf(key, leaf, toBytes(message), label(`randomizer ${leaf}`));
  return { label: `H5/W4 leaf ${leaf}`, publicKey, message, signature: bytesToHex(signature), valid: true };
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
].map(change => ({ ...first, ...change, valid: false }));

const path = new URL('../../test/vectors/browser-signer/vectors.json', import.meta.url);
writeFileSync(
  path,
  JSON.stringify(
    {
      source: 'demo/src/lib/lms/lms.ts (browser signer), fixed public seeds from demo/scripts/signer-fixture.ts',
      cases: [...cases, ...negatives],
    },
    null,
    2,
  ) + '\n',
);
console.log(`${cases.length} valid and ${negatives.length} invalid cases for ${publicKey}`);
