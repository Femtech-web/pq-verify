import { bytesToHex, hexToBytes, type Hex } from 'viem';
import { deriveKey, LMOTS, LMS, publicKeyOf, signWithLeaf, type LmsKey } from './lms';

export type SignerErrorCode = 'EXHAUSTED' | 'DESTROYED';

export class SignerError extends Error {
  constructor(readonly code: SignerErrorCode) {
    super(code === 'EXHAUSTED' ? 'Every one-time signature of this key is used.' : 'This key was discarded.');
  }
}

const random = (length: number) => crypto.getRandomValues(new Uint8Array(length));

/**
 * Experimental, demo-only LMS signer for a throwaway key that lives in one browser tab.
 *
 * This is not key custody and does not meet NIST SP 800-208. The seed is ordinary page
 * memory that any script on the page could read, and nothing is ever stored. That is the
 * point: a key that is never persisted cannot be restored to an older leaf counter, copied
 * into a second tab or rolled back after a crash. Losing the tab loses the key, never its
 * state. Use it only for testnet demonstrations with nothing of value behind it.
 *
 * Leaves are reserved before any signing work and never handed out again, even when
 * signing or sending fails. Signing is synchronous, so two signatures cannot interleave.
 */
export class DisposableSigner {
  /** LMS_SHA256_M32_H5 with LMOTS_SHA256_N32_W4: 32 one-time signatures. */
  static readonly lmsType = 5 as const;
  static readonly lmotsType = 3 as const;

  readonly publicKey: Hex;
  readonly capacity = 1 << LMS[DisposableSigner.lmsType].h;
  #key: LmsKey | undefined;
  #next = 0;

  private constructor(key: LmsKey) {
    this.#key = key;
    this.publicKey = bytesToHex(publicKeyOf(key));
  }

  static generate(): DisposableSigner {
    return new DisposableSigner(deriveKey(this.lmsType, this.lmotsType, random(32), random(16)));
  }

  get used(): number {
    return this.#next;
  }

  get remaining(): number {
    return this.#key ? this.capacity - this.#next : 0;
  }

  /** Signs a 32-byte digest with the next unused leaf. */
  sign(digest: Hex): { signature: Hex; leaf: number } {
    if (!this.#key) throw new SignerError('DESTROYED');
    if (this.#next >= this.capacity) throw new SignerError('EXHAUSTED');
    const leaf = this.#next++;
    const message = hexToBytes(digest);
    if (message.length !== 32) throw new Error('Expected a 32-byte digest');
    return { signature: bytesToHex(signWithLeaf(this.#key, leaf, message, random(32))), leaf };
  }

  /** Overwrites the seed; the signer refuses to sign afterwards. */
  destroy(): void {
    this.#key?.seed.fill(0);
    this.#key = undefined;
  }
}

/** One-time signatures in a disposable key. */
export const disposableCapacity = 1 << LMS[DisposableSigner.lmsType].h;

/** Sizes of the disposable key's public key and signatures, for display. */
export const disposableSizes = {
  publicKey: 56,
  signature: 4 + 4 + 32 + 32 * LMOTS[DisposableSigner.lmotsType].p + 4 + 32 * LMS[DisposableSigner.lmsType].h,
};
