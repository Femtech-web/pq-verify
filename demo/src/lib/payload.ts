import { authorizationDigest, inspectLmsKey, validateAuthorization, type Authorization } from 'pq-verify';
import { decodeFunctionData, getAddress, hexToBytes, isHex, type Hex } from 'viem';
import { counterAbi } from '../config';
import { leafIndex } from './format';

export const PAYLOAD_KIND = 'pq-verify/pqaccount-authorization';

/** A locally signed, public instruction. It contains no private key material. */
export interface SignedPayload {
  authorization: Authorization;
  signature: Hex;
  digest: Hex;
  newNumber: bigint;
  leaf: number;
}

export interface Expected {
  chainId: number;
  account: string;
  counter: string;
}

export class PayloadError extends Error {}

const decimal = (value: unknown, name: string): bigint => {
  if (typeof value !== 'string' || !/^(0|[1-9][0-9]*)$/.test(value))
    throw new PayloadError(`${name} must be a decimal string`);
  return BigInt(value);
};

/**
 * Accepts only what this demo may relay: a zero-value `setNumber` call on the
 * configured counter through the configured account on the configured chain.
 */
export function parsePayload(text: string, expected: Expected): SignedPayload {
  let json: Record<string, unknown>;
  try {
    json = JSON.parse(text);
  } catch {
    throw new PayloadError('This is not valid JSON.');
  }
  if (json.kind !== PAYLOAD_KIND || json.version !== 1)
    throw new PayloadError('Unknown payload format. Use the demo signing script.');
  const raw = json.authorization as Record<string, unknown> | undefined;
  if (!raw || typeof raw !== 'object') throw new PayloadError('Missing authorization.');

  let authorization: Authorization;
  try {
    authorization = {
      chainId: Number(decimal(raw.chainId, 'chainId')),
      account: getAddress(String(raw.account)),
      verifier: getAddress(String(raw.verifier)),
      publicKey: raw.publicKey as Hex,
      signerEpoch: decimal(raw.signerEpoch, 'signerEpoch'),
      target: getAddress(String(raw.target)),
      value: decimal(raw.value, 'value'),
      data: raw.data as Hex,
      callGas: decimal(raw.callGas, 'callGas'),
      nonce: decimal(raw.nonce, 'nonce'),
      deadline: decimal(raw.deadline, 'deadline'),
    };
    validateAuthorization(authorization);
  } catch (error) {
    if (error instanceof PayloadError) throw error;
    throw new PayloadError(`Invalid authorization: ${(error as Error).message}`);
  }

  if (authorization.chainId !== expected.chainId)
    throw new PayloadError(`Signed for chain ${authorization.chainId}, not Sepolia.`);
  if (authorization.account !== getAddress(expected.account)) throw new PayloadError('Signed for a different account.');
  if (authorization.target !== getAddress(expected.counter))
    throw new PayloadError('This demo only relays calls to the demo counter.');
  if (authorization.value !== 0n) throw new PayloadError('This demo only relays zero-value calls.');

  let newNumber: bigint;
  try {
    const call = decodeFunctionData({ abi: counterAbi, data: authorization.data });
    if (call.functionName !== 'setNumber') throw new Error();
    newNumber = call.args[0];
  } catch {
    throw new PayloadError('This demo only relays ProtectedCounter.setNumber(uint256).');
  }

  const signature = json.signature;
  if (typeof signature !== 'string' || !isHex(signature, { strict: true }) || signature.length % 2) {
    throw new PayloadError('Missing or malformed signature.');
  }
  const expectedBytes = inspectLmsKey(authorization.publicKey).signatureBytes;
  const bytes = hexToBytes(signature);
  if (bytes.length !== expectedBytes)
    throw new PayloadError(`Expected a ${expectedBytes}-byte LMS signature, got ${bytes.length}.`);

  const digest = authorizationDigest(authorization);
  if (json.digest !== undefined && String(json.digest).toLowerCase() !== digest) {
    throw new PayloadError('The included digest does not match the instruction.');
  }
  return { authorization, signature, digest, newNumber, leaf: leafIndex(signature) };
}
