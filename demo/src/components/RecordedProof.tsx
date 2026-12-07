import { authorizationDigest, verifyOnchain, type Authorization } from 'pq-verify';
import { useEffect, useState } from 'react';
import { decodeFunctionData } from 'viem';
import { counterAbi, explorer, recordedProof } from '../config';
import { simulateExecute, type Outcome } from '../lib/account';
import { publicClient } from '../lib/client';
import { ExternalLink } from './ExternalLink';
import { Step, type StepStatus } from './Step';
import { TamperCheck } from './TamperCheck';
import { TechnicalDetails } from './TechnicalDetails';

type Proof = NonNullable<typeof recordedProof>;

interface Live {
  digestMatches: boolean;
  signatureValid?: boolean;
  replay?: Outcome;
  error?: string;
}

export function RecordedProof() {
  if (!recordedProof) {
    return (
      <section className="panel" aria-labelledby="proof-title">
        <h2 id="proof-title">No recorded transaction yet</h2>
        <p className="sub">
          The current contracts have not been exercised on Sepolia yet, so there is nothing to replay. Earlier records
          belong to a previous version of the account and are kept in the repository's evidence history.
        </p>
      </section>
    );
  }
  return <ProofView proof={recordedProof} />;
}

function ProofView({ proof }: { proof: Proof }) {
  const [live, setLive] = useState<Live>();
  const authorization: Authorization = {
    chainId: proof.chainId,
    account: proof.account,
    verifier: proof.verifier,
    publicKey: proof.publicKey,
    signerEpoch: proof.signerEpoch,
    target: proof.target,
    value: proof.value,
    data: proof.data,
    callGas: proof.callGas,
    nonce: proof.nonce,
    deadline: proof.deadline,
  };
  const signedNumber = decodeFunctionData({ abi: counterAbi, data: proof.data }).args?.[0] as bigint;

  useEffect(() => {
    let cancelled = false;
    const digestMatches = authorizationDigest(authorization) === proof.digest;
    setLive({ digestMatches });
    (async () => {
      try {
        const [signatureValid, replay] = await Promise.all([
          verifyOnchain(publicClient, proof.verifier, proof.publicKey, proof.digest, proof.signature),
          simulateExecute(authorization, proof.signature),
        ]);
        if (!cancelled) setLive({ digestMatches, signatureValid, replay });
      } catch (e) {
        if (!cancelled) setLive({ digestMatches, error: e instanceof Error ? e.message.split('\n')[0] : String(e) });
      }
    })();
    return () => {
      cancelled = true;
    };
    // The recorded proof never changes while the page is open.
  }, []);

  const signed: StepStatus = !live ? 'pending' : live.digestMatches ? 'done' : 'failed';
  const verified: StepStatus =
    live?.signatureValid === undefined ? (live?.error ? 'failed' : 'pending') : live.signatureValid ? 'done' : 'failed';
  const replay: StepStatus = !live?.replay
    ? live?.error
      ? 'failed'
      : 'pending'
    : live.replay.ok
      ? 'failed'
      : 'refused';

  return (
    <section className="panel" aria-labelledby="proof-title">
      <h2 id="proof-title">The recorded transaction</h2>
      <p className="sub">
        Recorded in Sepolia block {proof.blockNumber.toLocaleString('en-US')}. Your browser re-checks it now. No wallet
        needed.
      </p>
      {live?.error && (
        <p className="error" role="alert">
          Could not reach Sepolia: {live.error}
        </p>
      )}

      <ol className="checks">
        <Step status={signed} title={`An instruction was signed: “set the counter to ${signedNumber}”`}>
          Its fingerprint, recomputed here, matches the record.
        </Step>
        <Step status={verified} title="The signature is valid">
          {verified === 'pending' ? 'Asking the verifier contract…' : 'Confirmed just now by the verifier contract.'}
        </Step>
        <Step status="done" title="The contract carried it out">
          <ExternalLink href={explorer('tx', proof.transactionHash)}>View transaction</ExternalLink>
        </Step>
        <Step status={replay} title="Sending it again is rejected">
          {proof.replayTransactionHash ? (
            <ExternalLink href={explorer('tx', proof.replayTransactionHash)}>View rejected replay</ExternalLink>
          ) : (
            'Checked just now against the account.'
          )}
        </Step>
      </ol>

      <TamperCheck authorization={authorization} signature={proof.signature} signedNumber={signedNumber} />
      <TechnicalDetails authorization={authorization} signature={proof.signature} digest={proof.digest} />
    </section>
  );
}
