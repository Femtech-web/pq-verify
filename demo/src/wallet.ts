import { connectorsForWallets, getDefaultConfig } from '@rainbow-me/rainbowkit';
import { coinbaseWallet, injectedWallet, metaMaskWallet, rabbyWallet } from '@rainbow-me/rainbowkit/wallets';
import { createConfig, http } from 'wagmi';
import { deployment, rpcUrl } from './config';

const appName = 'PQ-Verify demo';
const chains = [deployment.chain] as const;
const transports = { [deployment.chain.id]: http(rpcUrl) };
const projectId = import.meta.env.VITE_WALLETCONNECT_PROJECT_ID?.trim();

/** WalletConnect needs a project ID; without one, only browser-extension wallets are offered. */
export const wagmiConfig = projectId
  ? getDefaultConfig({ appName, projectId, chains, transports, ssr: false })
  : createConfig({
      chains,
      transports,
      connectors: connectorsForWallets(
        [{ groupName: 'Browser wallets', wallets: [metaMaskWallet, rabbyWallet, coinbaseWallet, injectedWallet] }],
        { appName, projectId: 'direct-wallets-only' },
      ),
      ssr: false,
    });
