import { getAddress, parseAbi, type Address, type Hex } from 'viem';
import { sepolia } from 'viem/chains';
import recorded from '../../evidence/sepolia.json';
import recordedReplay from '../../evidence/sepolia-replay.json';
import recordedExamination from '../../evidence/sepolia-examined.json';

const env = import.meta.env;

/** Contracts deployed on Ethereum Sepolia on 2026-12-06 (see docs/EVIDENCE.md). */
export const deployment = {
  chain: sepolia,
  verifier: getAddress(env.VITE_VERIFIER_ADDRESS ?? recorded.deployment.ERC7913LMSVerifier.address),
  account: getAddress(env.VITE_ACCOUNT_ADDRESS ?? recorded.deployment.PQAccount.address),
  counter: getAddress(env.VITE_COUNTER_ADDRESS ?? recorded.deployment.ProtectedCounter.address),
};

/** Public RPC for reads; the connected wallet is only used to send transactions. */
export const rpcUrl: string = env.VITE_SEPOLIA_RPC_URL ?? 'https://ethereum-sepolia-rpc.publicnode.com';

export const explorer = (kind: 'tx' | 'address' | 'block', value: string | bigint) =>
  `https://sepolia.etherscan.io/${kind}/${value}`;

export const counterAbi = parseAbi([
  'function number() view returns (uint256)',
  'function account() view returns (address)',
  'function setNumber(uint256 number_)',
  'error Unauthorized()',
]);

export const recordedProof = {
  chainId: recorded.chainId,
  account: getAddress(recorded.account),
  verifier: getAddress(recorded.verifier),
  publicKey: recorded.publicKey as Hex,
  signerEpoch: BigInt(recorded.signerEpoch),
  target: getAddress(recorded.target) as Address,
  value: BigInt(recorded.value),
  data: recorded.data as Hex,
  nonce: BigInt(recorded.nonce),
  deadline: BigInt(recorded.deadline),
  signature: recorded.signature as Hex,
  digest: recorded.digest as Hex,
  transactionHash: recorded.transactionHash as Hex,
  gasUsed: BigInt(recorded.measurements.fullAuthorizationGas),
  blockNumber: BigInt(recordedExamination.blockNumber),
  examinerChecks: recordedExamination.checks.length,
  examinerMismatches: recordedExamination.mismatches,
  replay: {
    transactionHash: recordedReplay.transactionHash as Hex,
    gasUsed: recordedReplay.gasUsed,
    status: recordedReplay.status,
  },
};

const repository = 'https://github.com/Femtech-web/pq-verify';
export const links = {
  sdk: 'https://www.npmjs.com/package/pq-verify',
  contracts: `${repository}/tree/main/contracts`,
  evidence: `${repository}/blob/main/docs/EVIDENCE.md`,
  security: `${repository}/blob/main/SECURITY.md`,
  repository,
};
