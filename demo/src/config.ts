import { getAddress, type Address, type Hex } from 'viem';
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

// The playground factory, once deployed: a build-time override or the recorded deployment.
const playgroundRecord = import.meta.glob<{ factory: string }>('../../evidence/playground-sepolia.json', {
  eager: true,
  import: 'default',
})['../../evidence/playground-sepolia.json'];

/** PlaygroundFactory on Sepolia, or undefined while it is not deployed. */
export const playgroundFactory = pick(env.VITE_PLAYGROUND_FACTORY, playgroundRecord?.factory);

/** Sponsored actions per playground account; must match the relay's limit. */
export const sponsoredActionsPerAccount = 5;

/** Public RPC for reads; the connected wallet is only used to send transactions. */
export const rpcUrl: string = env.VITE_SEPOLIA_RPC_URL ?? 'https://ethereum-sepolia-rpc.publicnode.com';

export const explorer = (kind: 'tx' | 'address' | 'block', value: string | bigint) =>
  `https://sepolia.etherscan.io/${kind}/${value}`;

export { counterAbi } from './lib/abi';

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

/** Shape of the cross-family run written by scripts/mldsa/mldsa-sepolia.ts (evidence/mldsa-sepolia.json). */
interface FamilyRun {
  account: string;
  counter: string;
  mldsaVerifier: string;
  compositeVerifier: string;
  keys: { lms: string; mldsa: string; composite: string; ecdsaSigner: string };
  observations: {
    label: string;
    status: 'success' | 'reverted';
    gasUsed: string;
    transactionHash: string;
    signature: string;
    digest: string;
  }[];
}
const familyRecords = import.meta.glob<Record<string, unknown>>('../../evidence/mldsa-sepolia{,-examined}.json', {
  eager: true,
  import: 'default',
});
const familyRun = familyRecords['../../evidence/mldsa-sepolia.json'] as unknown as FamilyRun | undefined;
const familyExamination = familyRecords['../../evidence/mldsa-sepolia-examined.json'] as
  { checks: unknown[]; mismatches: number } | undefined;

/** The Sepolia account that moved from LMS to ML-DSA-44 to composite ECDSA + ML-DSA-44, if recorded. */
export const signatureFamilies =
  familyRun && familyExamination
    ? {
        account: getAddress(familyRun.account),
        counter: getAddress(familyRun.counter),
        mldsaVerifier: getAddress(familyRun.mldsaVerifier),
        compositeVerifier: getAddress(familyRun.compositeVerifier),
        mldsaKey: familyRun.keys.mldsa as Hex,
        compositeKey: familyRun.keys.composite as Hex,
        steps: familyRun.observations.map(o => ({
          label: o.label,
          succeeded: o.status === 'success',
          gasUsed: BigInt(o.gasUsed),
          transactionHash: o.transactionHash as Hex,
          signature: o.signature as Hex,
          digest: o.digest as Hex,
        })),
        examinerChecks: familyExamination.checks.length,
        examinerMismatches: familyExamination.mismatches,
      }
    : undefined;

const repository = 'https://github.com/Femtech-web/pq-verify';
export const links = {
  sdk: 'https://www.npmjs.com/package/pq-verify',
  contracts: `${repository}/tree/main/contracts`,
  evidence: `${repository}/blob/main/docs/EVIDENCE.md`,
  security: `${repository}/blob/main/SECURITY.md`,
  mldsa: `${repository}/blob/main/docs/MLDSA.md`,
  zamaRoadmap: 'https://www.zama.org/post/zama-post-quantum-roadmap',
  repository,
};
