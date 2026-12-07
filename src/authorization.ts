import {
  concat,
  encodeAbiParameters,
  hashTypedData,
  keccak256,
  parseAbi,
  parseAbiParameters,
  hexToBytes,
  isAddress,
  type Address,
  type Hex,
  type PublicClient,
} from 'viem';

/** The value an ERC-7913 verifier returns for a valid signature: `verify.selector`. */
export const ERC7913_MAGIC = '0x024ad318' as const;
/** ABI of the reference `PQAccount` contract, including its errors and events. */
export const accountAbi = parseAbi([
  'constructor(address verifier_,bytes publicKey_,uint256 maxValue_)',
  'function verifier() view returns (address)',
  'function publicKey() view returns (bytes)',
  'function nonce() view returns (uint256)',
  'function signerEpoch() view returns (uint256)',
  'function maxValue() view returns (uint256)',
  'function authorizationDigest(address,uint256,bytes,uint256,uint256,uint256) view returns (bytes32)',
  'function execute(address target,uint256 value,bytes data,uint256 callGas,uint256 actionNonce,uint256 deadline,bytes signature) returns (bytes)',
  'function rotateSigner(address verifier_,bytes publicKey_)',
  'error InvalidSigner()',
  'error InvalidNonce()',
  'error Expired()',
  'error ValueLimit()',
  'error InvalidSignature()',
  'error ReentrantExecution()',
  'error OnlySelf()',
  'error ExecutionFailed(bytes reason)',
  'error InsufficientGas()',
  'event Executed(uint256 indexed nonce, address indexed target, uint256 value, bytes32 dataHash)',
  'event SignerRotated(address indexed verifier, bytes publicKey)',
]);
/** ABI of an ERC-7913 signature verifier. */
export const verifierAbi = parseAbi(['function verify(bytes key,bytes32 hash,bytes signature) view returns (bytes4)']);

/** Every field a `PQAccount` signature covers. Quantities are bigints, bytes are hex. */
export interface Authorization {
  chainId: number;
  account: Address;
  verifier: Address;
  publicKey: Hex;
  signerEpoch: bigint;
  target: Address;
  value: bigint;
  data: Hex;
  /** Gas the target call receives. The relayer must supply enough for all of it to arrive. */
  callGas: bigint;
  nonce: bigint;
  deadline: bigint;
}

/** Thrown when the account's onchain state no longer matches a prepared authorization. */
export class AuthorizationStateError extends Error {
  constructor(
    public readonly code: 'CHAIN_MISMATCH' | 'EXPIRED' | 'SIGNER_CHANGED' | 'NONCE_CHANGED' | 'VALUE_LIMIT',
    message: string,
  ) {
    super(message);
    this.name = 'AuthorizationStateError';
  }
}

const UINT256_MAX = (1n << 256n) - 1n;
function uint256(value: bigint, name: string) {
  if (typeof value !== 'bigint' || value < 0n || value > UINT256_MAX)
    throw new Error(`${name} must be a uint256 bigint`);
}
function address(value: Address, name: string) {
  if (typeof value !== 'string' || !isAddress(value)) throw new Error(`${name} must be a valid Ethereum address`);
}
function bytes(value: Hex, name: string, nonempty = false) {
  if (typeof value !== 'string' || !/^0x(?:[0-9a-fA-F]{2})*$/.test(value) || (nonempty && value === '0x'))
    throw new Error(`${name} must be canonical ${nonempty ? 'nonempty ' : ''}hex bytes`);
}
/** Throws if any field is malformed: bad address, non-canonical hex, or a number outside uint256. */
export function validateAuthorization(a: Authorization): void {
  if (!Number.isSafeInteger(a.chainId) || a.chainId <= 0) throw new Error('Invalid chainId');
  address(a.account, 'account');
  address(a.verifier, 'verifier');
  address(a.target, 'target');
  bytes(a.publicKey, 'publicKey', true);
  bytes(a.data, 'data');
  uint256(a.value, 'value');
  uint256(a.callGas, 'callGas');
  uint256(a.nonce, 'nonce');
  uint256(a.deadline, 'deadline');
  uint256(a.signerEpoch, 'signerEpoch');
  if (a.signerEpoch === 0n) throw new Error('PQAccount signerEpoch starts at one');
}

const callTypes = {
  Call: [
    { name: 'target', type: 'address' },
    { name: 'value', type: 'uint256' },
    { name: 'dataHash', type: 'bytes32' },
    { name: 'callGas', type: 'uint256' },
    { name: 'nonce', type: 'uint256' },
    { name: 'deadline', type: 'uint256' },
    { name: 'signerHash', type: 'bytes32' },
    { name: 'signerEpoch', type: 'uint256' },
  ],
} as const;

/**
 * The EIP-712 digest that `PQAccount` verifies. The LMS key signs these exact 32 bytes,
 * with no Ethereum `personal_sign` prefix.
 */
export function authorizationDigest(a: Authorization): Hex {
  validateAuthorization(a);
  return hashTypedData({
    domain: { name: 'PQAccount', version: '2', chainId: a.chainId, verifyingContract: a.account },
    types: callTypes,
    primaryType: 'Call',
    message: {
      target: a.target,
      value: a.value,
      dataHash: keccak256(a.data),
      callGas: a.callGas,
      nonce: a.nonce,
      deadline: a.deadline,
      signerHash: keccak256(concat([a.verifier, a.publicKey])),
      signerEpoch: a.signerEpoch,
    },
  });
}

/** RFC 8554 type identifiers the Solidity verifier accepts. Test coverage differs per pair; see docs/ALGORITHMS.md. */
export const supportedParameters = Object.freeze({
  lmsTypes: Object.freeze([5, 6, 7, 8, 9]),
  lmotsTypes: Object.freeze([1, 2, 3, 4]),
  hssLevels: Object.freeze({ min: 1, max: 8 }),
  developmentSigner: Object.freeze({ lmsType: 6, lmotsType: 3, capacity: 1024, reservedForRotation: 8 }),
});

/** Decodes a 56-byte LMS public key. It checks the format only, not who owns the key. */
export function inspectLmsKey(key: Hex) {
  bytes(key, 'key', true);
  const data = hexToBytes(key);
  if (data.length !== 56) throw new Error('Expected a 56-byte LMS public key');
  const view = new DataView(data.buffer, data.byteOffset, data.byteLength);
  const lmsType = view.getUint32(0, false),
    lmotsType = view.getUint32(4, false);
  if (lmsType < 5 || lmsType > 9 || lmotsType < 1 || lmotsType > 4)
    throw new Error('Unsupported RFC 8554 parameter type');
  const height = (lmsType - 4) * 5;
  return {
    lmsType,
    lmotsType,
    height,
    capacity: 2 ** height,
    publicKeyBytes: 56,
    signatureBytes: 44 + 32 * ([265, 133, 67, 34][lmotsType - 1] + height),
  };
}

/**
 * Builds an authorization for `account` from its current onchain state (verifier, key,
 * nonce, signer epoch). Rejects a wrong chain, an expired deadline or a value above the
 * account's `maxValue`.
 */
export async function prepareAuthorization(
  client: PublicClient,
  account: Address,
  action: Pick<Authorization, 'target' | 'value' | 'data' | 'callGas' | 'deadline'>,
  options: { expectedChainId?: number } = {},
): Promise<Authorization> {
  // Copy the caller's input before any await, so later changes to that object
  // cannot alter what gets prepared.
  action = Object.freeze({
    target: action.target,
    value: action.value,
    data: action.data,
    callGas: action.callGas,
    deadline: action.deadline,
  });
  const expectedChainId = options.expectedChainId ?? client.chain?.id;
  if (expectedChainId === undefined) throw new Error('Configure the client chain or supply expectedChainId');
  address(account, 'account');
  address(action.target, 'target');
  bytes(action.data, 'data');
  uint256(action.value, 'value');
  uint256(action.callGas, 'callGas');
  uint256(action.deadline, 'deadline');
  // Read everything at one block so the signer and nonce cannot come from either
  // side of a rotation.
  const blockNumber = await client.getBlockNumber({ cacheTime: 0 });
  const [chainId, verifier, publicKey, nonce, signerEpoch, maxValue, block] = await Promise.all([
    client.getChainId(),
    client.readContract({ address: account, abi: accountAbi, functionName: 'verifier', blockNumber }),
    client.readContract({ address: account, abi: accountAbi, functionName: 'publicKey', blockNumber }),
    client.readContract({ address: account, abi: accountAbi, functionName: 'nonce', blockNumber }),
    client.readContract({ address: account, abi: accountAbi, functionName: 'signerEpoch', blockNumber }),
    client.readContract({ address: account, abi: accountAbi, functionName: 'maxValue', blockNumber }),
    client.getBlock({ blockNumber }),
  ]);
  if (chainId !== expectedChainId)
    throw new AuthorizationStateError('CHAIN_MISMATCH', 'RPC chain differs from the configured application chain');
  if (action.value > maxValue) throw new AuthorizationStateError('VALUE_LIMIT', 'Action exceeds account maxValue');
  if (action.deadline < block.timestamp)
    throw new AuthorizationStateError('EXPIRED', 'Authorization deadline has passed');
  const result = { ...action, chainId, account, verifier, publicKey, nonce, signerEpoch };
  validateAuthorization(result);
  return Object.freeze(result);
}

/**
 * Suggests a `callGas` for an action: the target call's gas estimate from the account's
 * address, plus `headroomPercent` (default 25) and a fixed 25,000 buffer, because state can
 * change between estimating and executing. Unused committed gas is not charged.
 *
 * Do not rely on it for a target that catches its own failures: such a call also "succeeds"
 * on its cheaper failure path, and an RPC's gas estimator may settle there. Set `callGas`
 * from the gas the real work needs instead. Keep it well below the network's transaction
 * gas cap (16,777,216 under EIP-7825), or no relayer can ever execute the instruction.
 */
export async function estimateCallGas(
  client: PublicClient,
  account: Address,
  action: Pick<Authorization, 'target' | 'value' | 'data'>,
  headroomPercent = 25n,
): Promise<bigint> {
  address(account, 'account');
  address(action.target, 'target');
  bytes(action.data, 'data');
  uint256(action.value, 'value');
  const estimate = await client.estimateGas({
    account,
    to: action.target,
    value: action.value,
    data: action.data,
  });
  // eth_estimateGas includes the 21,000 transaction base cost, which an internal call does not pay.
  const execution = estimate > 21_000n ? estimate - 21_000n : estimate;
  return (execution * (100n + headroomPercent)) / 100n + 25_000n;
}

/**
 * Throws `AuthorizationStateError` if the account has moved on since `a` was prepared.
 * It never refreshes fields itself: a changed instruction needs a new signature.
 */
export async function assertAuthorizationCurrent(client: PublicClient, a: Authorization): Promise<void> {
  a = Object.freeze({ ...a });
  validateAuthorization(a);
  const current = await prepareAuthorization(client, a.account, a, { expectedChainId: a.chainId });
  if (current.nonce !== a.nonce)
    throw new AuthorizationStateError('NONCE_CHANGED', 'Account nonce changed; inspect pending or mined operations');
  if (
    current.signerEpoch !== a.signerEpoch ||
    current.verifier.toLowerCase() !== a.verifier.toLowerCase() ||
    current.publicKey.toLowerCase() !== a.publicKey.toLowerCase()
  )
    throw new AuthorizationStateError(
      'SIGNER_CHANGED',
      'Signer authority changed; old instructions must not be silently re-signed',
    );
}

/** Encodes `verifier || key`, the signer format used by OpenZeppelin's `SignatureChecker`. */
export function encodeSigner(verifier: Address, key: Hex): Hex {
  address(verifier, 'verifier');
  bytes(key, 'key', true);
  return concat([verifier, key]);
}

/**
 * Asks a deployed ERC-7913 verifier whether `signature` is valid for `digest`.
 * Returns false for an invalid signature; RPC failures throw.
 */
export async function verifyOnchain(
  client: PublicClient,
  verifier: Address,
  publicKey: Hex,
  digest: Hex,
  signature: Hex,
) {
  address(verifier, 'verifier');
  bytes(publicKey, 'publicKey', true);
  bytes(signature, 'signature');
  if (!/^0x[0-9a-fA-F]{64}$/.test(digest)) throw new Error('Expected a 32-byte digest');
  return (
    (await client.readContract({
      address: verifier,
      abi: verifierAbi,
      functionName: 'verify',
      args: [publicKey, digest, signature],
    })) === ERC7913_MAGIC
  );
}

/** ABI-encoded `PQAccount` constructor arguments, for deployment tools. */
export function encodeAccountConstructor(verifier: Address, publicKey: Hex, maxValue: bigint) {
  address(verifier, 'verifier');
  bytes(publicKey, 'publicKey', true);
  uint256(maxValue, 'maxValue');
  return encodeAbiParameters(parseAbiParameters('address,bytes,uint256'), [verifier, publicKey, maxValue]);
}
