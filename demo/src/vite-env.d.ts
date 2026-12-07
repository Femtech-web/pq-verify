/// <reference types="vite/client" />

interface ImportMetaEnv {
  /** Optional overrides, used only to point the page at a local Sepolia fork for testing. */
  readonly VITE_SEPOLIA_RPC_URL?: string;
  readonly VITE_VERIFIER_ADDRESS?: string;
  readonly VITE_ACCOUNT_ADDRESS?: string;
  readonly VITE_COUNTER_ADDRESS?: string;
}

interface Window {
  ethereum?: import('viem').EIP1193Provider;
}
