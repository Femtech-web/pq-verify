import { verifyOnchain } from 'pq-verify';
import { useEffect, useState } from 'react';
import { hexToBytes, toHex, type Address, type Hex } from 'viem';
import { counterAbi, explorer, links, recordedProof, signatureFamilies } from '../config';
import { publicClient } from '../lib/client';
import { byteLength, formatNumber } from '../lib/format';
import { ExternalLink } from './ExternalLink';
import { Step, type StepStatus } from './Step';

type Run = NonNullable<typeof signatureFamilies>;

// What each recorded transaction was meant to show, in the order the run sent them.
const titles: Record<string, string> = {
  'initial-lms-action': 'LMS set the counter to 1',
  'lms-authorizes-mldsa-registration': 'LMS handed control to an ML-DSA-44 key',
  'wrong-mldsa-key-rejected': 'A signature from another ML-DSA-44 key was rejected',
  'modified-mldsa-action-rejected': 'A changed instruction was rejected',
  'mldsa-authorized-state-change': 'ML-DSA-44 set the counter to 2',
  'mldsa-replay-rejected': 'Sending it again was rejected',
  'mldsa-authorizes-composite': 'ML-DSA-44 handed control to a composite key (ECDSA + ML-DSA-44)',
  'composite-with-wrong-mldsa-rejected': 'Valid ECDSA with a wrong ML-DSA-44 half was rejected',
  'composite-with-wrong-ecdsa-rejected': 'Valid ML-DSA-44 with a wrong ECDSA half was rejected',
  'composite-authorized-state-change': 'Composite (both signatures) set the counter to 3',
};

interface Rechecks {
  counter?: bigint;
  mldsa?: boolean;
  composite?: boolean;
  brokenECDSA?: boolean;
  brokenMLDSA?: boolean;
  error?: string;
}

/** Flips one byte of a signature at `offset`. */
function corrupt(signature: Hex, offset: number): Hex {
  const bytes = hexToBytes(signature);
  bytes[offset] ^= 0x01;
  return toHex(bytes);
}

export function SignatureFamilies() {
  if (!signatureFamilies) {
    return (
      <section className="panel" aria-labelledby="families-title">
        <h2 id="families-title">No recorded run yet</h2>
        <p className="sub">The ML-DSA-44 and composite contracts have not been exercised on Sepolia yet.</p>
      </section>
    );
  }
  return <FamiliesView run={signatureFamilies} />;
}

function FamiliesView({ run }: { run: Run }) {
  const [live, setLive] = useState<Rechecks>({});
  const step = (label: string) => run.steps.find(s => s.label === label)!;
  const mldsaAction = step('mldsa-authorized-state-change');
  const compositeAction = step('composite-authorized-state-change');

  useEffect(() => {
    let cancelled = false;
    const verify = (verifier: Address, key: Hex, digest: Hex, signature: Hex) =>
      verifyOnchain(publicClient, verifier, key, digest, signature);
    (async () => {
      try {
        const counter = await publicClient.readContract({
          address: run.counter,
          abi: counterAbi,
          functionName: 'number',
        });
        if (!cancelled) setLive({ counter });
        const { digest, signature } = compositeAction;
        const [mldsa, composite, brokenECDSA, brokenMLDSA] = await Promise.all([
          verify(run.mldsaVerifier, run.mldsaKey, mldsaAction.digest, mldsaAction.signature),
          verify(run.compositeVerifier, run.compositeKey, digest, signature),
          verify(run.compositeVerifier, run.compositeKey, digest, corrupt(signature, 10)),
          verify(run.compositeVerifier, run.compositeKey, digest, corrupt(signature, 65 + 500)),
        ]);
        if (!cancelled) setLive({ counter, mldsa, composite, brokenECDSA, brokenMLDSA });
      } catch (e) {
        if (!cancelled) setLive({ error: e instanceof Error ? e.message.split('\n')[0] : String(e) });
      }
    })();
    return () => {
      cancelled = true;
    };
    // The recorded run never changes while the page is open.
  }, []);

  const accepted = (value?: boolean): StepStatus =>
    value === undefined ? (live.error ? 'failed' : 'pending') : value ? 'done' : 'failed';
  const refused = (value?: boolean): StepStatus =>
    value === undefined ? (live.error ? 'failed' : 'pending') : value ? 'failed' : 'refused';

  const lms = step('initial-lms-action');
  const rows = [
    {
      name: 'LMS (hash-based)',
      gas: recordedProof?.gasUsed ?? lms.gasUsed,
      signature: byteLength(recordedProof?.signature ?? lms.signature),
      key: 56,
    },
    { name: 'ML-DSA-44 (lattice)', gas: mldsaAction.gasUsed, signature: byteLength(mldsaAction.signature), key: 1_312 },
    {
      name: 'Composite ECDSA + ML-DSA-44',
      gas: compositeAction.gasUsed,
      signature: byteLength(compositeAction.signature),
      key: byteLength(run.compositeKey),
    },
  ];

  return (
    <section className="panel" aria-labelledby="families-title">
      <h2 id="families-title">Beyond hash-based: ML-DSA-44 and composite</h2>
      <p className="sub">
        A second account switched signature families without changing its address: from LMS to ML-DSA-44 (NIST FIPS 204,
        lattice-based), then to a composite key that needs <strong>both</strong> an ECDSA and an ML-DSA-44 signature, so
        it stays safe while either one holds.{' '}
        <ExternalLink href={links.zamaRoadmap}>Zama's post-quantum roadmap</ExternalLink> plans lattice-based signatures
        and composite schemes for its protocol; this is an independent experiment, not affiliated.
      </p>

      <div className="counter-card counter-card-small">
        <p className="label">This account's counter on Sepolia</p>
        <output className="counter" aria-live="polite">
          {live.counter === undefined ? '…' : formatNumber(live.counter)}
        </output>
        <ExternalLink href={explorer('address', run.account)}>View account</ExternalLink>
      </div>

      <div className="box">
        <h3>Your browser checks now</h3>
        <p className="sub">Each check asks the deployed verifier contract. Nothing is signed or sent.</p>
        {live.error && (
          <p className="error" role="alert">
            Could not reach Sepolia: {live.error}
          </p>
        )}
        <ol className="checks">
          <Step status={accepted(live.mldsa)} title="The ML-DSA-44 signature is valid" />
          <Step status={accepted(live.composite)} title="The composite signature is valid" />
          <Step status={refused(live.brokenECDSA)} title="Break one byte of the ECDSA half: rejected" />
          <Step status={refused(live.brokenMLDSA)} title="Break one byte of the ML-DSA-44 half: rejected" />
        </ol>
      </div>

      <div className="box">
        <h3>What happened on Sepolia</h3>
        <p className="sub">
          Every step is a mined transaction. {formatNumber(run.examinerChecks)} independent checks,{' '}
          {run.examinerMismatches} mismatches.
        </p>
        <ol className="checks">
          {run.steps.map(s => (
            <Step key={s.label} status={s.succeeded ? 'done' : 'refused'} title={titles[s.label] ?? s.label}>
              <ExternalLink href={explorer('tx', s.transactionHash)}>View transaction</ExternalLink> ·{' '}
              {formatNumber(s.gasUsed)} gas
            </Step>
          ))}
        </ol>
      </div>

      <div className="box">
        <h3>Cost of one protected action</h3>
        <table className="compare">
          <thead>
            <tr>
              <th scope="col">Signature</th>
              <th scope="col">Gas</th>
              <th scope="col">Signature bytes</th>
              <th scope="col">Key bytes</th>
            </tr>
          </thead>
          <tbody>
            {rows.map(row => (
              <tr key={row.name}>
                <th scope="row">{row.name}</th>
                <td>{formatNumber(row.gas)}</td>
                <td>{formatNumber(row.signature)}</td>
                <td>{formatNumber(row.key)}</td>
              </tr>
            ))}
          </tbody>
        </table>
        <p className="sub">
          Measured on Sepolia. ML-DSA-44 is research code with a trusted key-registration step;{' '}
          <ExternalLink href={links.mldsa}>read its limits</ExternalLink>.
        </p>
      </div>
    </section>
  );
}
