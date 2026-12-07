import { accountAbi, inspectLmsKey } from 'pq-verify';
import { useCallback, useEffect, useState } from 'react';
import type { Address, Hex } from 'viem';
import { counterAbi, deployment } from '../config';
import { publicClient } from '../lib/client';

export interface LiveState {
  chainId: number;
  blockNumber: bigint;
  counter: bigint;
  nonce: bigint;
  signerEpoch: bigint;
  verifier: Address;
  publicKey: Hex;
  scheme: ReturnType<typeof inspectLmsKey>;
}

/** Reads the deployed contracts at one block so the values are consistent. */
export function useLiveState() {
  const [state, setState] = useState<LiveState>();
  const [error, setError] = useState<string>();
  const [loading, setLoading] = useState(true);

  const refresh = useCallback(async () => {
    setLoading(true);
    setError(undefined);
    try {
      const chainId = await publicClient.getChainId();
      if (chainId !== deployment.chain.id) throw new Error(`The RPC reports chain ${chainId}, not Ethereum Sepolia.`);
      const blockNumber = await publicClient.getBlockNumber({ cacheTime: 0 });
      const account = { address: deployment.account, abi: accountAbi, blockNumber } as const;
      const [counter, nonce, signerEpoch, verifier, publicKey] = await Promise.all([
        publicClient.readContract({
          address: deployment.counter,
          abi: counterAbi,
          functionName: 'number',
          blockNumber,
        }),
        publicClient.readContract({ ...account, functionName: 'nonce' }),
        publicClient.readContract({ ...account, functionName: 'signerEpoch' }),
        publicClient.readContract({ ...account, functionName: 'verifier' }),
        publicClient.readContract({ ...account, functionName: 'publicKey' }),
      ]);
      setState({
        chainId,
        blockNumber,
        counter,
        nonce,
        signerEpoch,
        verifier,
        publicKey,
        scheme: inspectLmsKey(publicKey),
      });
    } catch (e) {
      setError(e instanceof Error ? e.message.split('\n')[0] : String(e));
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void refresh();
  }, [refresh]);

  return { state, error, loading, refresh };
}
