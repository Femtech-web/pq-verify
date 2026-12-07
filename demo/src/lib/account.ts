import { accountAbi, type Authorization } from 'pq-verify';
import { BaseError, ContractFunctionRevertedError, decodeErrorResult, type Address, type Hex } from 'viem';
import { counterAbi } from '../config';
import { publicClient } from './client';

export type Outcome = { ok: true } | { ok: false; error: string; explanation: string };

const explanations: Record<string, string> = {
  InvalidNonce: 'This instruction was already used. Each one works only once.',
  InvalidSignature: 'The signature does not match this exact instruction.',
  Expired: 'The instruction has expired.',
  ValueLimit: 'It asks the account to send more ETH than allowed.',
  ReentrantExecution: 'The account refused a nested call.',
  Unauthorized: 'Only the account may change the counter.',
};

function explain(error: string): string {
  return explanations[error] ?? 'The contract refused the call.';
}

function revertName(error: unknown): string {
  if (!(error instanceof BaseError)) return 'UnknownError';
  const reverted = error.walk(e => e instanceof ContractFunctionRevertedError);
  if (!(reverted instanceof ContractFunctionRevertedError)) return 'UnknownError';
  const name = reverted.data?.errorName ?? 'UnknownError';
  if (name !== 'ExecutionFailed') return name;
  // The target's own revert is wrapped; surface it.
  try {
    return decodeErrorResult({ abi: counterAbi, data: reverted.data?.args?.[0] as Hex }).errorName;
  } catch {
    return 'ExecutionFailed';
  }
}

/** Runs `execute` as an `eth_call` against current Sepolia state: a real contract verdict, no gas spent. */
export async function simulateExecute(authorization: Authorization, signature: Hex, from?: Address): Promise<Outcome> {
  try {
    await publicClient.simulateContract({
      address: authorization.account,
      abi: accountAbi,
      functionName: 'execute',
      args: [
        authorization.target,
        authorization.value,
        authorization.data,
        authorization.callGas,
        authorization.nonce,
        authorization.deadline,
        signature,
      ],
      account: from,
    });
    return { ok: true };
  } catch (error) {
    const name = revertName(error);
    if (name === 'UnknownError') throw error;
    return { ok: false, error: name, explanation: explain(name) };
  }
}
