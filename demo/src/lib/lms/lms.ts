/**
 * RFC 8554 LMS key generation and signing with SHA-256, for small trees (H5, H10).
 * Private values follow RFC 8554 Appendix A, so RFC Test Case 2's published seeds
 * reproduce its published keys and signatures. Pure functions only: leaf bookkeeping
 * lives in `DisposableSigner`.
 */
import { sha256 } from '@noble/hashes/sha2';

export const LMOTS = {
  1: { w: 1, p: 265, ls: 7 },
  2: { w: 2, p: 133, ls: 6 },
  3: { w: 4, p: 67, ls: 4 },
  4: { w: 8, p: 34, ls: 0 },
} as const;
export const LMS = { 5: { h: 5 }, 6: { h: 10 } } as const;
export type LmotsType = keyof typeof LMOTS;
export type LmsType = keyof typeof LMS;

const D_PBLC = 0x8080;
const D_MESG = 0x8181;
const D_LEAF = 0x8282;
const D_INTR = 0x8383;

const u32 = (v: number) => Uint8Array.of(v >>> 24, (v >>> 16) & 255, (v >>> 8) & 255, v & 255);
const u16 = (v: number) => Uint8Array.of(v >>> 8, v & 255);

function concat(...parts: Uint8Array[]): Uint8Array {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let offset = 0;
  for (const part of parts) {
    out.set(part, offset);
    offset += part.length;
  }
  return out;
}

const H = (...parts: Uint8Array[]) => sha256(concat(...parts));

function coef(s: Uint8Array, i: number, w: number): number {
  const byte = s[Math.floor((i * w) / 8)];
  return (byte >> (8 - (w * (i % (8 / w)) + w))) & ((1 << w) - 1);
}

/** Q followed by its two-byte checksum (RFC 8554 Section 4.4). */
function withChecksum(q: Uint8Array, ots: LmotsType): Uint8Array {
  const { w, ls } = LMOTS[ots];
  let sum = 0;
  for (let i = 0; i < (32 * 8) / w; i++) sum += (1 << w) - 1 - coef(q, i, w);
  return concat(q, u16(sum << ls));
}

function chain(id: Uint8Array, q: number, i: number, from: number, to: number, value: Uint8Array): Uint8Array {
  let tmp = value;
  for (let j = from; j < to; j++) tmp = H(id, u32(q), u16(i), Uint8Array.of(j), tmp);
  return tmp;
}

const privateValue = (id: Uint8Array, seed: Uint8Array, q: number, i: number) =>
  H(id, u32(q), u16(i), Uint8Array.of(0xff), seed);

export interface LmsKey {
  lms: LmsType;
  ots: LmotsType;
  id: Uint8Array;
  seed: Uint8Array;
  /** T[1..2^(h+1)-1]; index 0 unused. */
  tree: Uint8Array[];
}

/** Builds the full Merkle tree for a seed and identifier. */
export function deriveKey(lms: LmsType, ots: LmotsType, seed: Uint8Array, id: Uint8Array): LmsKey {
  if (seed.length !== 32 || id.length !== 16) throw new Error('LMS seed is 32 bytes and I is 16 bytes');
  const { h } = LMS[lms];
  const { w, p } = LMOTS[ots];
  const leaves = 1 << h;
  const tree: Uint8Array[] = new Array(2 * leaves);
  for (let q = 0; q < leaves; q++) {
    const ends: Uint8Array[] = [];
    for (let i = 0; i < p; i++) ends.push(chain(id, q, i, 0, (1 << w) - 1, privateValue(id, seed, q, i)));
    const otsPublic = H(id, u32(q), u16(D_PBLC), ...ends);
    tree[leaves + q] = H(id, u32(leaves + q), u16(D_LEAF), otsPublic);
  }
  for (let r = leaves - 1; r >= 1; r--) tree[r] = H(id, u32(r), u16(D_INTR), tree[2 * r], tree[2 * r + 1]);
  return { lms, ots, id, seed, tree };
}

export const publicKeyOf = (key: LmsKey) => concat(u32(key.lms), u32(key.ots), key.id, key.tree[1]);

/** Signs `message` with leaf `q` and randomizer `c`. The caller must never reuse `q`. */
export function signWithLeaf(key: LmsKey, q: number, message: Uint8Array, c: Uint8Array): Uint8Array {
  const { h } = LMS[key.lms];
  const { p } = LMOTS[key.ots];
  if (!Number.isInteger(q) || q < 0 || q >= 1 << h) throw new Error('Leaf index out of range');
  if (c.length !== 32) throw new Error('Randomizer C is 32 bytes');
  const digest = withChecksum(H(key.id, u32(q), u16(D_MESG), c, message), key.ots);
  const { w } = LMOTS[key.ots];
  const ys: Uint8Array[] = [];
  for (let i = 0; i < p; i++) ys.push(chain(key.id, q, i, 0, coef(digest, i, w), privateValue(key.id, key.seed, q, i)));
  const path: Uint8Array[] = [];
  for (let i = 0, r = (1 << h) + q; i < h; i++) path.push(key.tree[(r >> i) ^ 1]);
  return concat(u32(q), u32(key.ots), c, ...ys, u32(key.lms), ...path);
}
