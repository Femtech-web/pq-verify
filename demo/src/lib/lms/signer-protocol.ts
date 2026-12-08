import type { Hex } from 'viem';
import { DisposableSigner, SignerError, type SignerErrorCode } from './disposable-signer';

/** Messages between the page and the signer worker. Only public values ever cross. */
export type Ask = { type: 'generate' } | { type: 'sign'; digest: Hex } | { type: 'destroy' };
export type Request = { id: number } & Ask;
export type Reply = { id: number } & (
  | { ok: true; publicKey?: Hex; signature?: Hex; leaf?: number; remaining: number; capacity: number }
  | { ok: false; code?: SignerErrorCode; message: string }
);

/**
 * The worker's whole state machine: one throwaway key at a time. Generating again discards
 * the previous key. Requests are handled one at a time, in order.
 */
export function createHandler() {
  let signer: DisposableSigner | undefined;
  return (request: Request): Reply => {
    const { id } = request;
    try {
      switch (request.type) {
        case 'generate':
          signer?.destroy();
          signer = DisposableSigner.generate();
          return { id, ok: true, publicKey: signer.publicKey, remaining: signer.remaining, capacity: signer.capacity };
        case 'sign': {
          if (!signer) throw new SignerError('DESTROYED');
          const { signature, leaf } = signer.sign(request.digest);
          return { id, ok: true, signature, leaf, remaining: signer.remaining, capacity: signer.capacity };
        }
        case 'destroy':
          signer?.destroy();
          signer = undefined;
          return { id, ok: true, remaining: 0, capacity: 0 };
      }
    } catch (error) {
      return {
        id,
        ok: false,
        code: error instanceof SignerError ? error.code : undefined,
        message: error instanceof Error ? error.message : 'Signing failed',
      };
    }
  };
}
