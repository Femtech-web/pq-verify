import { execFileSync } from 'node:child_process';
import type { Hex } from 'viem';

/**
 * Signs a 32-byte digest by running the `pq-lms` signer binary on `keyDirectory`.
 * The private key never enters this process. Node only.
 */
export function signDigest(
  signerBinary: string,
  keyDirectory: string,
  digest: Hex,
  options: { rotation?: boolean } = {},
): Hex {
  if (!/^0x[0-9a-fA-F]{64}$/.test(digest)) throw new Error('Expected a 32-byte digest');
  const args = ['sign', '--dir', keyDirectory, '--digest', digest];
  if (options.rotation) args.push('--rotation');
  const output = execFileSync(signerBinary, args, { encoding: 'utf8' });
  const result = JSON.parse(output) as { signature?: Hex };
  if (!result.signature || !/^0x(?:[0-9a-fA-F]{2})+$/.test(result.signature))
    throw new Error('Signer returned no canonical signature bytes');
  return result.signature;
}
