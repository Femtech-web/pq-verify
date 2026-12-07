import { getPublicClient } from 'wagmi/actions';
import { deployment } from '../config';
import { wagmiConfig } from '../wallet';

/** Reads go through the configured RPC, so the page works without a wallet. */
export const publicClient = getPublicClient(wagmiConfig, { chainId: deployment.chain.id });
