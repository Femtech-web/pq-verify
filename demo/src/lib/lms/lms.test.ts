import { execFileSync } from 'node:child_process';
import { readdirSync, readFileSync } from 'node:fs';
import { bytesToHex, hexToBytes, keccak256, toHex, type Hex } from 'viem';
import { describe, expect, it } from 'vitest';
import { DisposableSigner, disposableSizes, SignerError } from './disposable-signer';
import { deriveKey, publicKeyOf, signWithLeaf } from './lms';

interface RfcCase {
  lms: { publicKey: Hex; message: Hex; signature: Hex }[];
  privateKey: { topSeed: Hex; topI: Hex; bottomSeed: Hex; bottomI: Hex };
}
const rfc = JSON.parse(readFileSync(new URL('../../../../test/vectors/rfc8554/vectors.json', import.meta.url), 'utf8'))
  .cases[1] as RfcCase;

const digest = (n: number) => keccak256(toHex(`instruction ${n}`));

/** Leaf index and randomizer C of a published signature, so signing can be replayed byte for byte. */
function leafAndC(signature: Hex) {
  const bytes = hexToBytes(signature);
  return { q: new DataView(bytes.buffer).getUint32(0), c: bytes.slice(8, 40) };
}

describe('RFC 8554 Appendix F Test Case 2', () => {
  it('rebuilds the H5/W8 child key and its signature exactly', () => {
    const { bottomSeed, bottomI } = rfc.privateKey;
    const key = deriveKey(5, 4, hexToBytes(bottomSeed), hexToBytes(bottomI));
    expect(bytesToHex(publicKeyOf(key))).toBe(rfc.lms[1].publicKey);
    const { q, c } = leafAndC(rfc.lms[1].signature);
    expect(bytesToHex(signWithLeaf(key, q, hexToBytes(rfc.lms[1].message), c))).toBe(rfc.lms[1].signature);
  });

  it('rebuilds the H10/W4 top key and its signature exactly', () => {
    const { topSeed, topI } = rfc.privateKey;
    const key = deriveKey(6, 3, hexToBytes(topSeed), hexToBytes(topI));
    expect(bytesToHex(publicKeyOf(key))).toBe(rfc.lms[0].publicKey);
    const { q, c } = leafAndC(rfc.lms[0].signature);
    expect(bytesToHex(signWithLeaf(key, q, hexToBytes(rfc.lms[0].message), c))).toBe(rfc.lms[0].signature);
  });

  it('refuses out-of-range leaves and malformed inputs', () => {
    const key = deriveKey(5, 3, new Uint8Array(32), new Uint8Array(16));
    expect(() => signWithLeaf(key, 32, new Uint8Array(32), new Uint8Array(32))).toThrow('out of range');
    expect(() => signWithLeaf(key, -1, new Uint8Array(32), new Uint8Array(32))).toThrow('out of range');
    expect(() => signWithLeaf(key, 0, new Uint8Array(32), new Uint8Array(31))).toThrow('32 bytes');
    expect(() => deriveKey(5, 3, new Uint8Array(31), new Uint8Array(16))).toThrow('32 bytes');
  });
});

describe('DisposableSigner', () => {
  it('creates a fresh H5/W4 key each time', () => {
    const a = DisposableSigner.generate();
    const b = DisposableSigner.generate();
    expect(a.publicKey).not.toBe(b.publicKey);
    expect(hexToBytes(a.publicKey)).toHaveLength(disposableSizes.publicKey);
    expect(a.publicKey.slice(0, 18)).toBe('0x0000000500000003');
    expect(a.capacity).toBe(32);
    expect(a.remaining).toBe(32);
  });

  it('uses each leaf once, in order, until none are left', () => {
    const signer = DisposableSigner.generate();
    const leaves = Array.from({ length: 32 }, (_, n) => signer.sign(digest(n)));
    expect(leaves.map(s => s.leaf)).toEqual(Array.from({ length: 32 }, (_, n) => n));
    expect(new Set(leaves.map(s => s.signature)).size).toBe(32);
    for (const { signature, leaf } of leaves) {
      expect(hexToBytes(signature)).toHaveLength(disposableSizes.signature);
      expect(leafAndC(signature).q).toBe(leaf);
    }
    expect(signer.remaining).toBe(0);
    expect(() => signer.sign(digest(99))).toThrow(SignerError);
  });

  it('signing the same digest twice still spends two leaves', () => {
    const signer = DisposableSigner.generate();
    const first = signer.sign(digest(1));
    const second = signer.sign(digest(1));
    expect([first.leaf, second.leaf]).toEqual([0, 1]);
    expect(first.signature).not.toBe(second.signature);
  });

  it('a failed signing still consumes its leaf', () => {
    const signer = DisposableSigner.generate();
    expect(() => signer.sign('0x1234')).toThrow('32-byte digest');
    expect(signer.used).toBe(1);
    expect(signer.sign(digest(2)).leaf).toBe(1);
  });

  it('refuses to sign after being discarded', () => {
    const signer = DisposableSigner.generate();
    signer.destroy();
    expect(signer.remaining).toBe(0);
    expect(() => signer.sign(digest(3))).toThrow(new SignerError('DESTROYED').message);
  });

  it('never exposes its seed', () => {
    const signer = DisposableSigner.generate();
    expect(Object.keys(signer)).toEqual(['publicKey', 'capacity']);
    expect(JSON.stringify(signer)).not.toMatch(/seed/);
  });
});

describe('DisposableSigner against the independent Python verifier', () => {
  /** examiner/rfc8554.py, written separately from RFC 8554, judges each signature. */
  function pythonVerdicts(cases: { publicKey: Hex; message: Hex; signature: Hex }[]): boolean[] {
    const script = [
      'import json, sys',
      "sys.path.insert(0, 'examiner')",
      'from rfc8554 import verify_lms',
      'b = lambda h: bytes.fromhex(h[2:])',
      "print(json.dumps([verify_lms(b(c['publicKey']), b(c['message']), b(c['signature'])) for c in json.load(sys.stdin)]))",
    ].join('\n');
    const root = new URL('../../../../', import.meta.url).pathname;
    return JSON.parse(execFileSync('python3', ['-c', script], { cwd: root, input: JSON.stringify(cases) }).toString());
  }

  it('accepts all 32 signatures of a fresh random key and rejects altered ones', () => {
    const signer = DisposableSigner.generate();
    const cases = Array.from({ length: 32 }, (_, n) => {
      const message = digest(n);
      return { publicKey: signer.publicKey, message, signature: signer.sign(message).signature };
    });
    const altered = [
      { ...cases[3], message: digest(99) },
      {
        ...cases[3],
        signature: `${cases[3].signature.slice(0, -2)}${cases[3].signature.endsWith('00') ? '01' : '00'}` as Hex,
      },
      { ...cases[3], publicKey: DisposableSigner.generate().publicKey },
    ];
    expect(pythonVerdicts([...cases, ...altered])).toEqual([...Array(32).fill(true), false, false, false]);
  });
});

describe('leaf reservation', () => {
  it('stays exhausted: refused attempts after the last leaf change nothing', () => {
    const signer = DisposableSigner.generate();
    for (let n = 0; n < 32; n++) signer.sign(digest(n));
    for (let n = 0; n < 3; n++) expect(() => signer.sign(digest(n))).toThrow(new SignerError('EXHAUSTED').message);
    expect([signer.used, signer.remaining]).toEqual([32, 0]);
  });

  it('hands out distinct leaves to interleaved callers', async () => {
    const signer = DisposableSigner.generate();
    const results = await Promise.all(
      Array.from({ length: 8 }, (_, n) => Promise.resolve().then(() => signer.sign(digest(n)).leaf)),
    );
    expect(new Set(results).size).toBe(8);
  });

  it('cannot be rebuilt from a seed: the only way to get a signer is a fresh random key', () => {
    expect(DisposableSigner.generate.length).toBe(0);
    expect(
      Object.getOwnPropertyNames(DisposableSigner).filter(
        name => typeof (DisposableSigner as never)[name] === 'function',
      ),
    ).toEqual(['generate']);
  });
});

describe('source guards for the signing flow', () => {
  const root = new URL('../../', import.meta.url).pathname;
  const files = (dir: string): string[] =>
    readdirSync(root + dir, { withFileTypes: true }).flatMap(entry =>
      entry.isDirectory()
        ? files(`${dir}/${entry.name}`)
        : /\.(ts|tsx)$/.test(entry.name) && !/\.test\./.test(entry.name)
          ? [`${dir}/${entry.name}`]
          : [],
    );
  const source = files('.')
    .filter(f => !f.startsWith('./lib/lms/lms.test'))
    .map(f => [f, readFileSync(root + f, 'utf8')] as const);

  it('never stores anything in the browser', () => {
    for (const [file, text] of source)
      expect(text, file).not.toMatch(/localStorage|sessionStorage|indexedDB|document\.cookie|caches\.open/);
  });

  it('never logs or injects raw HTML', () => {
    for (const [file, text] of source) {
      expect(text, file).not.toMatch(/console\.(log|info|debug|warn|error)/);
      expect(text, file).not.toMatch(/dangerouslySetInnerHTML|innerHTML|eval\(|new Function/);
    }
  });

  it('keeps the signer out of the page: only the worker imports it', () => {
    const importers = source
      .filter(([, text]) => /^import (?!type )[^;]*from '\.{1,2}\/(lms\/)?(disposable-signer|lms|signer-protocol)'/m.test(text))
      .map(([file]) => file);
    expect(importers.sort()).toEqual(['./lib/lms/disposable-signer.ts', './lib/lms/signer-protocol.ts', './lib/lms/signer.worker.ts']);
  });

  it('only derives keys from fresh randomness in app code', () => {
    const callers = source.filter(([, text]) => /deriveKey\(/.test(text)).map(([file]) => file);
    expect(callers.sort()).toEqual(['./lib/lms/disposable-signer.ts', './lib/lms/lms.ts']);
  });
});
