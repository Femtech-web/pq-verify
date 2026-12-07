import {
  encodeFunctionData,
  getAddress,
  keccak256,
  parseTransaction,
  recoverTransactionAddress,
  TransactionNotFoundError,
  TransactionReceiptNotFoundError,
  type Address,
  type Hex,
  type PublicClient,
  type Transaction,
  type TransactionReceipt,
  type TransactionSerialized,
} from 'viem';
import { open } from 'node:fs/promises';
import { basename, dirname, join, resolve } from 'node:path';
import {
  accountAbi,
  authorizationDigest,
  assertAuthorizationCurrent,
  AuthorizationStateError,
  type Authorization,
} from './authorization.js';

/** A signed relay transaction saved to disk, with everything needed to re-check it. */
export interface SubmissionRecord {
  readonly version: 2;
  readonly id: Hex;
  readonly authorization: Readonly<Authorization>;
  readonly signature: Hex;
  readonly serializedTransaction: Hex;
  readonly sender: Address;
  readonly nativeNonce: bigint;
  /** Where the record is stored. Not part of the saved JSON. */
  readonly file: string;
}

/** The observed state of a saved transaction. `needs-review` means do not resend automatically. */
export type SubmissionInspection = {
  status: 'ready' | 'pending' | 'mined' | 'needs-review';
  execution?: 'success' | 'reverted';
  reason?: string;
  receipt?: TransactionReceipt;
};

/** A saved record or signed transaction is malformed, tampered with or out of scope. */
export class InvalidSubmissionError extends Error {
  constructor(message = 'Submission record or signed transaction is invalid') {
    super(message);
    this.name = 'InvalidSubmissionError';
  }
}

/** A broadcast may or may not have reached the network; inspect the same record before retrying. */
export class SubmissionUncertainError extends Error {
  readonly submissionId: Hex;
  constructor(submissionId: Hex) {
    super(`Broadcast outcome is uncertain for ${submissionId}; inspect this same submission before retrying`);
    this.name = 'SubmissionUncertainError';
    this.submissionId = submissionId;
  }
}

const invalid = (message: string): never => {
  throw new InvalidSubmissionError(message);
};
const hex = (value: unknown, nonempty = false): Hex => {
  if (typeof value !== 'string' || !/^0x(?:[0-9a-fA-F]{2})*$/.test(value) || (nonempty && value === '0x')) {
    return invalid('Expected canonical byte-aligned hexadecimal data');
  }
  return value.toLowerCase() as Hex;
};
const uint = (value: unknown): bigint => {
  if (typeof value !== 'bigint' || value < 0n || value >= 1n << 256n)
    return invalid('Invalid unsigned authorization integer');
  return value;
};
const decimal = (value: unknown): bigint => {
  if (typeof value !== 'string' || !/^(0|[1-9][0-9]*)$/.test(value))
    return invalid('Invalid canonical decimal integer');
  return uint(BigInt(value));
};

function normalizeAuthorization(a: Authorization): Authorization {
  if (!a || !Number.isSafeInteger(a.chainId) || a.chainId <= 0) return invalid('Invalid authorization chain');
  try {
    const normalized: Authorization = {
      chainId: a.chainId,
      account: getAddress(a.account),
      verifier: getAddress(a.verifier),
      publicKey: hex(a.publicKey, true),
      signerEpoch: uint(a.signerEpoch),
      target: getAddress(a.target),
      value: uint(a.value),
      data: hex(a.data),
      callGas: uint(a.callGas),
      nonce: uint(a.nonce),
      deadline: uint(a.deadline),
    };
    authorizationDigest(normalized);
    return normalized;
  } catch (error) {
    if (error instanceof InvalidSubmissionError) throw error;
    return invalid('Invalid authorization context');
  }
}

async function deriveRecord(
  file: string,
  authorization: Authorization,
  signature: Hex,
  serializedTransaction: Hex,
): Promise<SubmissionRecord> {
  const a = normalizeAuthorization(authorization);
  const sig = hex(signature, true);
  const raw = hex(serializedTransaction, true);
  try {
    const transaction = parseTransaction(raw as TransactionSerialized);
    if (transaction.type !== 'legacy' && transaction.type !== 'eip1559')
      return invalid('Only chain-protected legacy and EIP-1559 transactions are accepted');
    if (!transaction.chainId || transaction.chainId !== a.chainId)
      return invalid('Signed transaction chain does not match authorization');
    if (transaction.type === 'legacy' && (transaction.v === undefined || transaction.v < 35n))
      return invalid('Legacy transaction must use EIP-155 replay protection');
    if (!transaction.r || !transaction.s) return invalid('Transaction must already be signed');
    if (!transaction.to || getAddress(transaction.to) !== a.account || (transaction.value ?? 0n) !== 0n)
      return invalid('Outer transaction must call the account with zero value');
    const expected = encodeFunctionData({
      abi: accountAbi,
      functionName: 'execute',
      args: [a.target, a.value, a.data, a.callGas, a.nonce, a.deadline, sig],
    });
    if (hex(transaction.data ?? '0x') !== expected.toLowerCase())
      return invalid('Signed calldata does not exactly match the approved authorization and signature');
    const sender = getAddress(
      await recoverTransactionAddress({
        serializedTransaction: raw as TransactionSerialized,
      }),
    );
    const nonce = transaction.nonce ?? 0;
    if (!Number.isSafeInteger(nonce) || nonce < 0) return invalid('Invalid native transaction nonce');
    return Object.freeze({
      version: 2 as const,
      id: keccak256(raw),
      authorization: Object.freeze(a),
      signature: sig,
      serializedTransaction: raw,
      sender,
      nativeNonce: BigInt(nonce),
      file: resolve(file),
    });
  } catch (error) {
    if (error instanceof InvalidSubmissionError) throw error;
    return invalid('Signed transaction could not be decoded or its sender recovered');
  }
}

function wire(record: SubmissionRecord) {
  const a = record.authorization;
  return {
    version: 2,
    id: record.id,
    authorization: {
      chainId: a.chainId,
      account: a.account,
      verifier: a.verifier,
      publicKey: a.publicKey,
      signerEpoch: a.signerEpoch.toString(),
      target: a.target,
      value: a.value.toString(),
      data: a.data,
      callGas: a.callGas.toString(),
      nonce: a.nonce.toString(),
      deadline: a.deadline.toString(),
    },
    signature: record.signature,
    serializedTransaction: record.serializedTransaction,
    sender: record.sender,
    nativeNonce: record.nativeNonce.toString(),
  };
}
const encode = (record: SubmissionRecord) => `${JSON.stringify(wire(record), null, 2)}\n`;
async function syncDirectory(directory: string) {
  const handle = await open(directory, 'r');
  try {
    await handle.sync();
  } finally {
    await handle.close();
  }
}

/**
 * Saves an already signed relay transaction before it is broadcast, so a lost RPC
 * response never leads to signing a second, different instruction. The directory must
 * already exist. Node only.
 */
export async function persistSubmission(
  directory: string,
  authorization: Authorization,
  signature: Hex,
  serializedTransaction: Hex,
): Promise<SubmissionRecord> {
  const id = keccak256(hex(serializedTransaction, true));
  const file = join(resolve(directory), `${id}.json`);
  const record = await deriveRecord(file, authorization, signature, serializedTransaction);
  // The caller creates the directory: creating it here would suggest the parent
  // directories are as durable as the record itself.
  await syncDirectory(resolve(directory));
  let handle;
  try {
    handle = await open(file, 'wx', 0o600);
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code !== 'EEXIST') throw error;
    const existing = await loadSubmission(file);
    if (encode(existing) !== encode(record))
      return invalid('Existing transaction id has a different authorization context');
    return existing;
  }
  // If writing fails, the partial file is kept for review and never overwritten.
  try {
    await handle.writeFile(encode(record));
    await handle.sync();
  } finally {
    await handle.close();
  }
  await syncDirectory(dirname(file));
  return record;
}

/** Loads and fully re-validates a saved record, including its transaction hash and sender. No RPC. */
export async function loadSubmission(file: string): Promise<SubmissionRecord> {
  const absolute = resolve(file);
  const handle = await open(absolute, 'r');
  try {
    const text = await handle.readFile({ encoding: 'utf8' });
    let value;
    try {
      value = JSON.parse(text);
    } catch {
      return invalid('Submission file is corrupt or incomplete');
    }
    let record: SubmissionRecord;
    try {
      const a = value.authorization;
      record = await deriveRecord(
        absolute,
        {
          ...a,
          signerEpoch: decimal(a.signerEpoch),
          value: decimal(a.value),
          callGas: decimal(a.callGas),
          nonce: decimal(a.nonce),
          deadline: decimal(a.deadline),
        },
        value.signature,
        value.serializedTransaction,
      );
    } catch (error) {
      if (error instanceof InvalidSubmissionError) throw error;
      return invalid('Submission file has invalid context');
    }
    // Requiring the exact canonical bytes also rejects edited, extra or duplicated fields.
    if (basename(absolute) !== `${record.id}.json`)
      return invalid('Submission filename does not match its transaction hash');
    if (text !== encode(record)) return invalid('Submission file is not its canonical validated record');
    await handle.sync();
    await syncDirectory(dirname(absolute));
    return record;
  } finally {
    await handle.close();
  }
}

async function durableRecord(record: SubmissionRecord): Promise<SubmissionRecord> {
  if (!record || typeof record.file !== 'string') return invalid('Use a persisted or loaded submission record');
  const stored = await loadSubmission(record.file);
  if (encode(stored) !== encode(record)) return invalid('In-memory submission differs from its immutable file');
  return stored;
}

const review = (reason: string): SubmissionInspection => ({
  status: 'needs-review',
  reason,
});
function matchesTransaction(record: SubmissionRecord, transaction: Transaction): boolean {
  const parsed = parseTransaction(record.serializedTransaction as TransactionSerialized);
  return (
    transaction.hash.toLowerCase() === record.id &&
    transaction.from.toLowerCase() === record.sender.toLowerCase() &&
    transaction.to?.toLowerCase() === record.authorization.account.toLowerCase() &&
    transaction.value === 0n &&
    BigInt(transaction.nonce) === record.nativeNonce &&
    transaction.input.toLowerCase() === hex(parsed.data ?? '0x') &&
    transaction.type === parsed.type &&
    (transaction.chainId === undefined || transaction.chainId === record.authorization.chainId)
  );
}

/**
 * Reports whether a saved transaction is ready, pending, mined or needs review. A
 * successful receipt shows the call ran, not that the application did what you expected.
 */
export async function inspectSubmission(
  client: PublicClient,
  submission: SubmissionRecord,
): Promise<SubmissionInspection> {
  const record = await durableRecord(submission);
  if ((await client.getChainId()) !== record.authorization.chainId) return review('CHAIN_MISMATCH');
  let receipt: TransactionReceipt | undefined;
  try {
    receipt = await client.getTransactionReceipt({ hash: record.id });
  } catch (error) {
    if (!(error instanceof TransactionReceiptNotFoundError)) throw error;
  }
  let transaction: Transaction | undefined;
  try {
    transaction = await client.getTransaction({ hash: record.id });
  } catch (error) {
    if (!(error instanceof TransactionNotFoundError)) throw error;
  }
  if (receipt) {
    if (receipt.transactionHash.toLowerCase() !== record.id || !transaction || !matchesTransaction(record, transaction))
      return review('RECEIPT_TRANSACTION_MISMATCH');
    const block = await client.getBlock({ blockNumber: receipt.blockNumber });
    if (
      block.hash !== receipt.blockHash ||
      block.number !== receipt.blockNumber ||
      transaction.blockHash !== receipt.blockHash ||
      transaction.blockNumber !== receipt.blockNumber ||
      transaction.transactionIndex !== receipt.transactionIndex
    )
      return review('NONCANONICAL_RECEIPT');
    if (
      receipt.from.toLowerCase() !== record.sender.toLowerCase() ||
      receipt.to?.toLowerCase() !== record.authorization.account.toLowerCase()
    )
      return review('RECEIPT_CONTEXT_MISMATCH');
    if (receipt.status !== 'success' && receipt.status !== 'reverted') return review('INVALID_RECEIPT_STATUS');
    return {
      status: 'mined',
      execution: receipt.status === 'success' ? 'success' : 'reverted',
      receipt,
    };
  }
  if (transaction && !matchesTransaction(record, transaction)) return review('TRANSACTION_CONTEXT_MISMATCH');
  if (transaction && (transaction.blockHash !== null || transaction.blockNumber !== null))
    return review('MINED_TRANSACTION_WITHOUT_RECEIPT');
  try {
    await assertAuthorizationCurrent(client, record.authorization);
  } catch (error) {
    if (error instanceof AuthorizationStateError) return review(error.code);
    throw error;
  }
  const [latest, pending] = await Promise.all([
    client.getTransactionCount({ address: record.sender, blockTag: 'latest' }),
    client.getTransactionCount({ address: record.sender, blockTag: 'pending' }),
  ]);
  const latestNonce = BigInt(latest),
    pendingNonce = BigInt(pending);
  if (latestNonce > record.nativeNonce) return review('NATIVE_NONCE_CONSUMED');
  if (latestNonce < record.nativeNonce) return review('NATIVE_NONCE_GAP');
  if (pendingNonce < latestNonce) return review('INCONSISTENT_NATIVE_NONCES');
  if (transaction) return { status: 'pending' };
  if (pendingNonce > record.nativeNonce) return review('OTHER_PENDING_TRANSACTION');
  return { status: 'ready' };
}

/** Sends the saved transaction bytes unchanged, only if it is still ready. Never signs or replaces anything. */
export async function broadcastSubmission(
  client: PublicClient,
  submission: SubmissionRecord,
): Promise<SubmissionInspection> {
  const record = await durableRecord(submission);
  const before = await inspectSubmission(client, record);
  if (before.status !== 'ready') return before;
  try {
    const hash = await client.request({
      method: 'eth_sendRawTransaction',
      params: [record.serializedTransaction],
    });
    if (hash.toLowerCase() !== record.id) throw new SubmissionUncertainError(record.id);
    return await inspectSubmission(client, record);
  } catch {
    throw new SubmissionUncertainError(record.id);
  }
}
