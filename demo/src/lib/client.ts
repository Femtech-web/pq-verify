import { createPublicClient, createWalletClient, custom, http, type Address, type WalletClient } from 'viem';
import { deployment, rpcUrl } from '../config';

export const publicClient = createPublicClient({ chain: deployment.chain, transport: http(rpcUrl) });

export class WalletError extends Error {}

/** Connects the injected browser wallet and makes sure it is on Sepolia. */
export async function connectWallet(): Promise<{ wallet: WalletClient; address: Address }> {
  const provider = window.ethereum;
  if (!provider) throw new WalletError('No browser wallet found. Install one, or use the read-only replay.');
  const wallet = createWalletClient({ chain: deployment.chain, transport: custom(provider) });
  const [address] = await wallet.requestAddresses();
  if (!address) throw new WalletError('The wallet did not share an account.');
  if ((await wallet.getChainId()) !== deployment.chain.id) {
    try {
      await wallet.switchChain({ id: deployment.chain.id });
    } catch {
      throw new WalletError('Switch your wallet to Ethereum Sepolia (chain 11155111) and try again.');
    }
  }
  return { wallet, address };
}
