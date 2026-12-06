import {
  concat, encodeAbiParameters, hashTypedData, keccak256, parseAbi, parseAbiParameters,
  type Address, type Hex, type PublicClient,
} from 'viem';
import { execFileSync } from 'node:child_process';

export const ERC7913_MAGIC = '0x024ad318' as const;
export const accountAbi = parseAbi([
  'constructor(address verifier_,bytes publicKey_,uint256 maxValue_)',
  'function verifier() view returns (address)',
  'function publicKey() view returns (bytes)',
  'function nonce() view returns (uint256)',
  'function signerEpoch() view returns (uint256)',
  'function maxValue() view returns (uint256)',
  'function authorizationDigest(address,uint256,bytes,uint256,uint256) view returns (bytes32)',
  'function execute(address target,uint256 value,bytes data,uint256 actionNonce,uint256 deadline,bytes signature) returns (bytes)',
  'function rotateSigner(address verifier_,bytes publicKey_)',
]);
export const verifierAbi = parseAbi([
  'function verify(bytes key,bytes32 hash,bytes signature) view returns (bytes4)',
]);

export interface Authorization {
  chainId: number;
  account: Address;
  verifier: Address;
  publicKey: Hex;
  signerEpoch: bigint;
  target: Address;
  value: bigint;
  data: Hex;
  nonce: bigint;
  deadline: bigint;
}

const callTypes = { Call: [
  { name: 'target', type: 'address' }, { name: 'value', type: 'uint256' },
  { name: 'dataHash', type: 'bytes32' }, { name: 'nonce', type: 'uint256' },
  { name: 'deadline', type: 'uint256' }, { name: 'signerHash', type: 'bytes32' },
  { name: 'signerEpoch', type: 'uint256' },
] } as const;

/** EIP-712 Call; LMS signs these exact 32 bytes, without an Ethereum personal-sign prefix. */
export function authorizationDigest(a: Authorization): Hex {
  if (!Number.isSafeInteger(a.chainId) || a.chainId <= 0) throw new Error('Invalid chainId');
  if (a.publicKey === '0x') throw new Error('Public key must not be empty');
  return hashTypedData({
    domain: { name: 'PQAccount', version: '1', chainId: a.chainId, verifyingContract: a.account },
    types: callTypes, primaryType: 'Call',
    message: { target: a.target, value: a.value, dataHash: keccak256(a.data), nonce: a.nonce,
      deadline: a.deadline, signerHash: keccak256(concat([a.verifier, a.publicKey])), signerEpoch: a.signerEpoch },
  });
}

export const supportedParameters = Object.freeze({
  lmsTypes: [5, 6, 7, 8, 9], lmotsTypes: [1, 2, 3, 4], hssLevels: { min: 1, max: 8 },
  developmentSigner: { lmsType: 6, lmotsType: 3, capacity: 1024 },
});

/** Inspect canonical raw RFC 8554 public keys; this does not validate their provenance. */
export function inspectLmsKey(key: Hex) {
  const bytes = Buffer.from(key.slice(2), 'hex');
  if (bytes.length !== 56 || key.length !== 114 || !/^0x[0-9a-fA-F]+$/.test(key)) throw new Error('Expected a 56-byte LMS public key');
  const lmsType = bytes.readUInt32BE(0), lmotsType = bytes.readUInt32BE(4);
  if (lmsType < 5 || lmsType > 9 || lmotsType < 1 || lmotsType > 4) throw new Error('Unsupported RFC 8554 parameter type');
  const height = (lmsType - 4) * 5;
  return { lmsType, lmotsType, height, capacity: 2 ** height, publicKeyBytes: 56,
    signatureBytes: 44 + 32 * ([265, 133, 67, 34][lmotsType - 1] + height) };
}

export async function prepareAuthorization(client: PublicClient, account: Address,
  action: Pick<Authorization, 'target' | 'value' | 'data' | 'deadline'>): Promise<Authorization> {
  // One pinned block avoids composing a signer/nonce snapshot across a rotation.
  const blockNumber = await client.getBlockNumber({ cacheTime: 0 });
  const [chainId, verifier, publicKey, nonce, signerEpoch, maxValue] = await Promise.all([
    client.getChainId(),
    client.readContract({ address: account, abi: accountAbi, functionName: 'verifier', blockNumber }),
    client.readContract({ address: account, abi: accountAbi, functionName: 'publicKey', blockNumber }),
    client.readContract({ address: account, abi: accountAbi, functionName: 'nonce', blockNumber }),
    client.readContract({ address: account, abi: accountAbi, functionName: 'signerEpoch', blockNumber }),
    client.readContract({ address: account, abi: accountAbi, functionName: 'maxValue', blockNumber }),
  ]);
  if (action.value > maxValue) throw new Error('Action exceeds account maxValue');
  return { ...action, chainId, account, verifier, publicKey, nonce, signerEpoch };
}

/** Delegates secret-key handling to the durable Go signer; never prints private material. */
export function signDigest(signerBinary: string, keyDirectory: string, digest: Hex): Hex {
  if (!/^0x[0-9a-fA-F]{64}$/.test(digest)) throw new Error('Expected a 32-byte digest');
  const output = execFileSync(signerBinary, ['sign', '--dir', keyDirectory, '--digest', digest], { encoding: 'utf8' });
  const result = JSON.parse(output) as { signature?: Hex };
  if (!result.signature || !/^0x[0-9a-fA-F]+$/.test(result.signature)) throw new Error('Signer returned no signature');
  return result.signature;
}

/** An encoded standalone signer for OpenZeppelin SignatureChecker consumers. */
export const encodeSigner = (verifier: Address, key: Hex): Hex => concat([verifier, key]);

export async function verifyOnchain(client: PublicClient, verifier: Address, publicKey: Hex, digest: Hex, signature: Hex) {
  return (await client.readContract({ address: verifier, abi: verifierAbi, functionName: 'verify', args: [publicKey, digest, signature] })) === ERC7913_MAGIC;
}

/** Constructor args for deterministic review/deployment tools. */
export const encodeAccountConstructor = (verifier: Address, publicKey: Hex, maxValue: bigint) =>
  encodeAbiParameters(parseAbiParameters('address,bytes,uint256'), [verifier, publicKey, maxValue]);
