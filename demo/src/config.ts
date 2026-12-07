import { getAddress, parseAbi, type Address, type Hex } from 'viem';
import { sepolia } from 'viem/chains';

/** Shape of the run record written by `npm run demo:sepolia` (evidence/sepolia.json). */
interface Manifest {
  chainId: number | string;
  account: string;
  verifier: string;
  publicKey: string;
  signerEpoch: number | string;
  target: string;
  value: number | string;
  data: string;
  callGas?: number | string;
  nonce: number | string;
  deadline: number | string;
  signature: string;
  digest: string;
  transactionHash: string;
  measurements: { fullAuthorizationGas: number | string };
  deployment: Record<'ERC7913LMSVerifier' | 'PQAccount' | 'ProtectedCounter', { address: string }>;
}

// The recorded Sepolia run, if the current contracts have been deployed. Older records
// (before PQAccount signed callGas) live in evidence/history/ and are never shown here.
const records = import.meta.glob<Record<string, unknown>>('../../evidence/sepolia{,-replay,-examined}.json', {
  eager: true,
  import: 'default',
});
const manifest = records['../../evidence/sepolia.json'] as unknown as Manifest | undefined;
const recorded = manifest?.callGas !== undefined ? manifest : undefined;
const replay = records['../../evidence/sepolia-replay.json'] as { transactionHash: string } | undefined;
const examination = records['../../evidence/sepolia-examined.json'] as
  { blockNumber: number | string; checks: unknown[]; mismatches: number } | undefined;

const env = import.meta.env;
export const chain = sepolia;

const pick = (override: string | undefined, fromRecord: string | undefined) =>
  override || fromRecord ? getAddress((override ?? fromRecord)!) : undefined;
const verifier = pick(env.VITE_VERIFIER_ADDRESS, recorded?.deployment.ERC7913LMSVerifier.address);
const account = pick(env.VITE_ACCOUNT_ADDRESS, recorded?.deployment.PQAccount.address);
const counter = pick(env.VITE_COUNTER_ADDRESS, recorded?.deployment.ProtectedCounter.address);

/** Whether contract addresses are known (from the recorded run or build-time overrides). */
export const deployed = Boolean(verifier && account && counter);

/** Contract addresses. Only read after checking `deployed`. */
export const deployment = { verifier: verifier!, account: account!, counter: counter! };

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

/** The recorded authorized action on Sepolia, if there is one for the current contracts. */
export const recordedProof =
  recorded && examination
    ? {
        chainId: Number(recorded.chainId),
        account: getAddress(recorded.account),
        verifier: getAddress(recorded.verifier),
        publicKey: recorded.publicKey as Hex,
        signerEpoch: BigInt(recorded.signerEpoch),
        target: getAddress(recorded.target) as Address,
        value: BigInt(recorded.value),
        data: recorded.data as Hex,
        callGas: BigInt(recorded.callGas!),
        nonce: BigInt(recorded.nonce),
        deadline: BigInt(recorded.deadline),
        signature: recorded.signature as Hex,
        digest: recorded.digest as Hex,
        transactionHash: recorded.transactionHash as Hex,
        gasUsed: BigInt(recorded.measurements.fullAuthorizationGas),
        blockNumber: BigInt(examination.blockNumber),
        examinerChecks: examination.checks.length,
        replayTransactionHash: replay?.transactionHash as Hex | undefined,
      }
    : undefined;

const repository = 'https://github.com/Femtech-web/pq-verify';
export const links = {
  sdk: 'https://www.npmjs.com/package/pq-verify',
  contracts: `${repository}/tree/main/contracts`,
  evidence: `${repository}/blob/main/docs/EVIDENCE.md`,
  security: `${repository}/blob/main/SECURITY.md`,
  repository,
};
