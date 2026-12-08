import {
  encodeFunctionData,
  hexToBytes,
  hashTypedData,
  keccak256,
  type Address,
  type Hex,
  type PublicClient,
} from 'viem';
import {
  accountAbi,
  assertAuthorizationCurrent,
  authorizationDigest,
  encodeSigner,
  prepareAuthorization,
  verifyOnchain,
  type Authorization,
} from './authorization.js';

/**
 * Gas to commit to the `rotateSigner` self-call: 100,000 plus `wordGas` per 32-byte word of
 * the larger of the current and next key. Under Cancun pricing a new storage word costs about
 * 22,000 gas, so the default is 25,000 (`test/GasGriefing.t.sol` measures every direction).
 * Chains that price state growth higher need more: on Sepolia in December 2026 a first write
 * cost about 105,000 gas, so measure it on the target chain and pass it as `wordGas`.
 */
export function rotationCallGas(currentKey: Hex, nextKey: Hex, wordGas = 25_000n): bigint {
  const words = Math.ceil(Math.max(hexToBytes(currentKey).length, hexToBytes(nextKey).length) / 32);
  return 100_000n + wordGas * BigInt(words);
}

/** A verifier deployment the account owner has reviewed and approved, pinned by its runtime code hash. */
export interface ApprovedVerifier {
  address: Address;
  runtimeCodeHash: Hex;
}

/** The digest the new key signs to prove it is held, bound to the exact rotation being prepared. */
export function rotationAcceptanceDigest(a: Authorization, verifier: Address, publicKey: Hex): Hex {
  encodeSigner(verifier, publicKey);
  const data = encodeFunctionData({ abi: accountAbi, functionName: 'rotateSigner', args: [verifier, publicKey] });
  if (
    a.target.toLowerCase() !== a.account.toLowerCase() ||
    a.value !== 0n ||
    a.data.toLowerCase() !== data.toLowerCase()
  )
    throw new Error('Key acceptance must bind the exact self-call rotation');
  return hashTypedData({
    domain: { name: 'PQVerify Key Acceptance', version: '1', chainId: a.chainId, verifyingContract: a.account },
    types: {
      KeyAcceptance: [
        { name: 'authorization', type: 'bytes32' },
        { name: 'verifier', type: 'address' },
        { name: 'keyHash', type: 'bytes32' },
      ],
    },
    primaryType: 'KeyAcceptance',
    message: { authorization: authorizationDigest(a), verifier, keyHash: keccak256(publicKey) },
  });
}

/**
 * Prepares a signer rotation after two checks: the new verifier is on the owner's
 * approved list, and the new key proves it is held by signing an acceptance digest.
 * The current key must then sign the returned authorization. The acceptance proof uses
 * one leaf of the new key even if the rotation is never submitted.
 */
export async function prepareSignerRotation(
  client: PublicClient,
  account: Address,
  destination: { verifier: Address; publicKey: Hex; deadline: bigint; callGas?: bigint },
  approvedVerifiers: readonly ApprovedVerifier[],
  proveNewKey: (digest: Hex) => Promise<Hex> | Hex,
): Promise<Authorization> {
  // Copy the inputs first, so neither the RPC client nor the proof callback can swap
  // the key or the policy while this function is waiting.
  const target = Object.freeze({
    verifier: destination.verifier,
    publicKey: destination.publicKey,
    deadline: destination.deadline,
    callGas: destination.callGas,
  });
  encodeSigner(target.verifier, target.publicKey);
  const approved = approvedVerifiers.find(item => item.address.toLowerCase() === target.verifier.toLowerCase());
  if (!approved || !/^0x[0-9a-fA-F]{64}$/.test(approved.runtimeCodeHash))
    throw new Error('Destination verifier is not in the owner-approved deployment policy');
  const expectedRuntimeCodeHash = approved.runtimeCodeHash.toLowerCase();
  async function checkCode() {
    const code = await client.getCode({ address: target.verifier });
    if (!code || code === '0x' || keccak256(code).toLowerCase() !== expectedRuntimeCodeHash)
      throw new Error('Destination verifier runtime differs from the approved deployment');
  }
  await checkCode();
  const currentKey = await client.readContract({ address: account, abi: accountAbi, functionName: 'publicKey' });
  const action = await prepareAuthorization(client, account, {
    target: account,
    value: 0n,
    deadline: target.deadline,
    callGas: target.callGas ?? rotationCallGas(currentKey, target.publicKey),
    data: encodeFunctionData({
      abi: accountAbi,
      functionName: 'rotateSigner',
      args: [target.verifier, target.publicKey],
    }),
  });
  const digest = rotationAcceptanceDigest(action, target.verifier, target.publicKey);
  const proof = await proveNewKey(digest);
  if (!(await verifyOnchain(client, target.verifier, target.publicKey, digest, proof)))
    throw new Error('Destination key acceptance proof was rejected');
  await checkCode();
  await assertAuthorizationCurrent(client, action);
  return action;
}
