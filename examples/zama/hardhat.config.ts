// Configuration shape follows Zama's FHEVM Hardhat template.
import "@fhevm/hardhat-plugin";
import "@nomicfoundation/hardhat-chai-matchers";
import "@nomicfoundation/hardhat-ethers";
import "@nomicfoundation/hardhat-verify";
import "@typechain/hardhat";
import "hardhat-deploy";
import "hardhat-gas-reporter";
import "solidity-coverage";
import type { HardhatUserConfig } from "hardhat/config";

const rawKey = process.env.SEPOLIA_PRIVATE_KEY;
const key = rawKey
  ? rawKey.startsWith("0x")
    ? rawKey
    : `0x${rawKey}`
  : undefined;
const config: HardhatUserConfig = {
  defaultNetwork: "hardhat",
  namedAccounts: { deployer: 0 },
  etherscan: { apiKey: { sepolia: process.env.ETHERSCAN_API_KEY ?? "" } },
  gasReporter: { enabled: process.env.REPORT_GAS === "true", currency: "USD" },
  networks: {
    hardhat: { chainId: 31337 },
    anvil: { url: "http://127.0.0.1:8545", chainId: 31337 },
    sepolia: {
      url: process.env.SEPOLIA_RPC_URL ?? "http://127.0.0.1:8545",
      chainId: 11155111,
      accounts: key ? [key] : [],
    },
  },
  paths: {
    sources: "./contracts",
    tests: "./test",
    artifacts: "./artifacts",
    cache: "./cache",
  },
  solidity: {
    version: "0.8.27",
    settings: {
      optimizer: { enabled: true, runs: 800 },
      evmVersion: "cancun",
      metadata: { bytecodeHash: "none" },
    },
  },
  typechain: { outDir: "types", target: "ethers-v6" },
  mocha: { timeout: 180000 },
};
export default config;
